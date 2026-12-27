import os
import sys
import json
import base64
import secrets
import logging
import asyncio
import subprocess
from datetime import datetime
from typing import Dict, Any, Optional, Tuple
from contextlib import contextmanager

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from app.config import settings

logger = logging.getLogger("threatlens.cti.vault")

ENTROPY_SALT = b"ThreatLensCTIVaultMasterKeyEntropy"


class VaultError(Exception):
    """Base exception for CTI Vault operations."""
    pass


class VaultIntegrityError(VaultError):
    """Raised when vault ciphertext is corrupted, tampered with, or cannot be decrypted."""
    pass


class VaultMasterKeyMissingError(VaultError):
    """Raised when an existing vault file has no corresponding master key (anti-orphan protection)."""
    pass


class VaultConcurrencyError(VaultError):
    """Raised when vault lock cannot be acquired or version conflict occurs."""
    pass


# Windows DPAPI binding via ctypes
def _dpapi_protect(data: bytes, entropy: bytes = ENTROPY_SALT) -> bytes:
    if os.name != "nt":
        # Fallback for testing on non-Windows environments if ever needed
        return data

    import ctypes
    from ctypes import wintypes

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    in_blob = DATA_BLOB(len(data), ctypes.cast(ctypes.create_string_buffer(data), ctypes.POINTER(ctypes.c_char)))
    entropy_blob = DATA_BLOB(len(entropy), ctypes.cast(ctypes.create_string_buffer(entropy), ctypes.POINTER(ctypes.c_char)))
    out_blob = DATA_BLOB()

    if not ctypes.windll.crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        "ThreatLensCTIVaultKey",
        ctypes.byref(entropy_blob),
        None,
        None,
        0,
        ctypes.byref(out_blob),
    ):
        raise ctypes.WinError()

    result = ctypes.string_at(out_blob.pbData, out_blob.cbData)
    ctypes.windll.kernel32.LocalFree(out_blob.pbData)
    return result


def _dpapi_unprotect(data: bytes, entropy: bytes = ENTROPY_SALT) -> bytes:
    if os.name != "nt":
        return data

    import ctypes
    from ctypes import wintypes

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    in_blob = DATA_BLOB(len(data), ctypes.cast(ctypes.create_string_buffer(data), ctypes.POINTER(ctypes.c_char)))
    entropy_blob = DATA_BLOB(len(entropy), ctypes.cast(ctypes.create_string_buffer(entropy), ctypes.POINTER(ctypes.c_char)))
    out_blob = DATA_BLOB()

    if not ctypes.windll.crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        ctypes.byref(entropy_blob),
        None,
        None,
        0,
        ctypes.byref(out_blob),
    ):
        raise ctypes.WinError()

    result = ctypes.string_at(out_blob.pbData, out_blob.cbData)
    ctypes.windll.kernel32.LocalFree(out_blob.pbData)
    return result


def mask_key(k: Optional[str]) -> str:
    """Masks secret key string for safe display."""
    if not k:
        return "Not Configured"
    cleaned = str(k).strip()
    if len(cleaned) <= 8:
        return "****"
    return cleaned[:4] + "*" * (len(cleaned) - 8) + cleaned[-4:]


class CTIVaultService:
    """Enterprise-grade secure CTI key vault utilizing Windows DPAPI, cross-process locking,

    atomic single-file persistence, and corruption safeguards outside OneDrive.
    """

    def __init__(self):
        self._async_lock = asyncio.Lock()

    @property
    def vault_dir(self) -> str:
        """Resolves secure directory outside OneDrive."""
        if settings.THREATLENS_VAULT_DIR:
            target = os.path.abspath(settings.THREATLENS_VAULT_DIR)
        elif os.name == "nt":
            local_app_data = os.environ.get("LOCALAPPDATA", os.path.expanduser("~"))
            target = os.path.join(local_app_data, "ThreatLens", "vault")
        else:
            target = os.path.join(os.path.expanduser("~"), ".local", "share", "threatlens", "vault")

        os.makedirs(target, exist_ok=True)
        return target

    @property
    def vault_file(self) -> str:
        return os.path.join(self.vault_dir, "vault.json")

    @property
    def master_dpapi_file(self) -> str:
        return os.path.join(self.vault_dir, ".master.dpapi")

    @property
    def lock_file(self) -> str:
        return os.path.join(self.vault_dir, ".vault.lock")

    def _apply_windows_acls(self, path: str):
        """Restricts Windows ACL permissions to running user and SYSTEM."""
        if os.name == "nt":
            try:
                username = os.environ.get("USERNAME", "")
                if username:
                    is_dir = os.path.isdir(path)
                    user_grant = f"{username}:(OI)(CI)F" if is_dir else f"{username}:F"
                    sys_grant = "*S-1-5-18:(OI)(CI)F" if is_dir else "*S-1-5-18:F"
                    subprocess.run(
                        [
                            "icacls",
                            path,
                            "/inheritance:r",
                            "/grant:r",
                            user_grant,
                            "/grant:r",
                            sys_grant,
                        ],
                        capture_output=True,
                        text=True,
                        timeout=5,
                    )
            except Exception as e:
                logger.debug(f"ACL assignment notice on {path}: {e}")

    @contextmanager
    def _file_lock(self, timeout_seconds: float = 5.0):
        """Cross-process file lock using msvcrt on Windows and fcntl on POSIX."""
        lock_fd = os.open(self.lock_file, os.O_CREAT | os.O_RDWR)
        start_time = asyncio.get_event_loop().time() if asyncio.get_event_loop().is_running() else 0
        acquired = False

        while True:
            try:
                if os.name == "nt":
                    import msvcrt
                    os.lseek(lock_fd, 0, os.SEEK_SET)
                    msvcrt.locking(lock_fd, msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                acquired = True
                break
            except Exception:
                import time
                time.sleep(0.05)
                # Check timeout
                if start_time and (asyncio.get_event_loop().time() - start_time) > timeout_seconds:
                    break

        if not acquired:
            os.close(lock_fd)
            raise VaultConcurrencyError("Could not acquire exclusive cross-process vault lock (timeout).")

        try:
            yield
        finally:
            try:
                if os.name == "nt":
                    import msvcrt
                    try:
                        os.lseek(lock_fd, 0, os.SEEK_SET)
                        msvcrt.locking(lock_fd, msvcrt.LK_UNLCK, 1)
                    except Exception:
                        pass
                else:
                    import fcntl
                    try:
                        fcntl.flock(lock_fd, fcntl.LOCK_UN)
                    except Exception:
                        pass
            finally:
                os.close(lock_fd)

    def _get_or_create_master_key(self) -> bytes:
        """Retrieves or creates the 256-bit DPAPI-protected master key.

        Enforces anti-orphan safeguard: never generates a new key if vault.json already exists!
        """
        vault_exists = os.path.exists(self.vault_file)

        if os.path.exists(self.master_dpapi_file):
            try:
                with open(self.master_dpapi_file, "rb") as f:
                    encrypted_key = f.read()
                raw_key = _dpapi_unprotect(encrypted_key)
                if len(raw_key) != 32:
                    raise ValueError(f"Invalid master key length: expected 32 bytes, got {len(raw_key)}")
                return raw_key
            except Exception as e:
                logger.error(f"Failed to unwrap DPAPI master key from {self.master_dpapi_file}: {e}")
                raise VaultMasterKeyMissingError(
                    f"DPAPI master key cannot be decrypted ({e}). Refusing to overwrite vault."
                )

        # Anti-orphan check: vault.json exists, but master key is missing
        if vault_exists:
            raise VaultMasterKeyMissingError(
                f"Existing vault found at {self.vault_file}, but DPAPI master key is missing at "
                f"{self.master_dpapi_file}. Refusing to generate a new key to avoid orphaning existing data."
            )

        # First-time setup: generate 256-bit key and wrap with DPAPI
        new_master_key = secrets.token_bytes(32)
        encrypted_key = _dpapi_protect(new_master_key)

        tmp_key_file = self.master_dpapi_file + ".tmp"
        with open(tmp_key_file, "wb") as f:
            f.write(encrypted_key)
            f.flush()
            os.fsync(f.fileno())

        os.replace(tmp_key_file, self.master_dpapi_file)
        self._apply_windows_acls(self.master_dpapi_file)
        logger.info(f"Generated and DPAPI-protected new CTI master key at {self.master_dpapi_file}.")
        return new_master_key

    def _derive_fernet(self, master_key: bytes, salt: bytes) -> Fernet:
        """Derives a Fernet instance using PBKDF2-HMAC-SHA256 with 480,000 iterations."""
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=480000,
        )
        derived = kdf.derive(master_key)
        fernet_key = base64.urlsafe_b64encode(derived)
        return Fernet(fernet_key)

    def _read_vault_unlocked(self, master_key: bytes) -> Dict[str, Any]:
        """Reads and decrypts the unified vault.json file.

        Raises VaultIntegrityError if corrupted or tampered with. Never silently discards existing data!
        """
        if not os.path.exists(self.vault_file):
            return {
                "format_version": 1,
                "vault_version": 0,
                "keys": {},
            }

        try:
            with open(self.vault_file, "r", encoding="utf-8") as f:
                envelope = json.load(f)
        except Exception as e:
            raise VaultIntegrityError(f"Vault file at {self.vault_file} is corrupted/invalid JSON: {e}")

        format_ver = envelope.get("format_version")
        if format_ver != 1:
            raise VaultIntegrityError(f"Unsupported vault format version: {format_ver}")

        try:
            salt = base64.b64decode(envelope["kdf"]["salt_b64"])
            ciphertext = base64.b64decode(envelope["ciphertext_b64"])
            fernet = self._derive_fernet(master_key, salt)
            decrypted_bytes = fernet.decrypt(ciphertext)
            keys_dict = json.loads(decrypted_bytes.decode("utf-8"))
        except InvalidToken:
            raise VaultIntegrityError(
                "Vault authentication/HMAC verification failed. The vault file has been tampered with "
                "or encrypted under a different master key."
            )
        except Exception as e:
            raise VaultIntegrityError(f"Failed to decrypt vault contents: {e}")

        return {
            "format_version": 1,
            "vault_version": envelope.get("vault_version", 1),
            "keys": keys_dict,
            "updated_at": envelope.get("updated_at"),
            "updated_by": envelope.get("updated_by"),
        }

    def _write_vault_unlocked(self, vault_data: Dict[str, Any], master_key: bytes):
        """Atomically writes salt, version, and encrypted ciphertext together in vault.json with round-trip check."""
        keys_dict = vault_data.get("keys", {})
        salt = secrets.token_bytes(16)
        fernet = self._derive_fernet(master_key, salt)

        payload_bytes = json.dumps(keys_dict).encode("utf-8")
        ciphertext = fernet.encrypt(payload_bytes)

        # In-memory round-trip verification before any disk write
        try:
            verify_bytes = fernet.decrypt(ciphertext)
            if json.loads(verify_bytes.decode("utf-8")) != keys_dict:
                raise ValueError("Round-trip payload equality mismatch.")
        except Exception as e:
            raise VaultIntegrityError(f"In-memory vault encryption verification failed ({e}). Disk write aborted.")

        new_version = vault_data.get("vault_version", 0) + 1
        envelope = {
            "format_version": 1,
            "vault_version": new_version,
            "kdf": {
                "algorithm": "PBKDF2-HMAC-SHA256",
                "iterations": 480000,
                "salt_b64": base64.b64encode(salt).decode("ascii"),
            },
            "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"),
            "updated_at": datetime.utcnow().isoformat() + "Z",
            "updated_by": vault_data.get("updated_by", "admin"),
        }

        tmp_path = self.vault_file + ".tmp"
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(envelope, f, indent=2)
            f.flush()
            os.fsync(f.fileno())

        os.replace(tmp_path, self.vault_file)
        self._apply_windows_acls(self.vault_file)
        logger.info(f"Successfully committed encrypted CTI Vault (version={new_version}) to {self.vault_file}.")

    async def update_keys(self, updates: Dict[str, Optional[str]], admin_user: str = "admin") -> Dict[str, str]:
        """Atomically merges non-empty key updates without erasing existing keys."""
        canonical_map = {
            "otx_key": "otx",
            "otx": "otx",
            "abuseipdb_key": "abuseipdb",
            "abuseipdb": "abuseipdb",
            "virustotal_key": "virustotal",
            "virustotal": "virustotal",
            "urlhaus_auth_key": "urlhaus",
            "urlhaus_key": "urlhaus",
            "urlhaus": "urlhaus",
        }

        async with self._async_lock:
            with self._file_lock():
                master_key = self._get_or_create_master_key()
                vault_data = self._read_vault_unlocked(master_key)
                keys_dict = vault_data.get("keys", {})

                # Merge updates
                for raw_key, raw_val in updates.items():
                    prov = canonical_map.get(raw_key.lower())
                    if not prov:
                        continue
                    if raw_val is None:
                        continue
                    cleaned = str(raw_val).strip()
                    if cleaned == "":
                        continue  # Empty string in UI preserves existing key!
                    keys_dict[prov] = cleaned

                vault_data["keys"] = keys_dict
                vault_data["updated_by"] = admin_user
                self._write_vault_unlocked(vault_data, master_key)

                # Hot-apply to active runtime singletons
                self._apply_in_memory(keys_dict)

                return {prov: mask_key(keys_dict.get(prov)) for prov in ["otx", "abuseipdb", "virustotal", "urlhaus"]}

    async def delete_key(self, provider: str, admin_user: str = "admin") -> Dict[str, str]:
        """Deletes an individual provider key without affecting others."""
        canonical_map = {
            "otx_key": "otx",
            "otx": "otx",
            "alienvault_otx": "otx",
            "abuseipdb_key": "abuseipdb",
            "abuseipdb": "abuseipdb",
            "virustotal_key": "virustotal",
            "virustotal": "virustotal",
            "urlhaus_auth_key": "urlhaus",
            "urlhaus_key": "urlhaus",
            "urlhaus": "urlhaus",
        }
        prov = canonical_map.get(provider.lower())
        if not prov:
            raise VaultError(f"Unknown CTI provider: '{provider}'")

        async with self._async_lock:
            with self._file_lock():
                master_key = self._get_or_create_master_key()
                vault_data = self._read_vault_unlocked(master_key)
                keys_dict = vault_data.get("keys", {})

                keys_dict.pop(prov, None)
                vault_data["keys"] = keys_dict
                vault_data["updated_by"] = admin_user
                self._write_vault_unlocked(vault_data, master_key)

                self._apply_in_memory(keys_dict)
                return {p: mask_key(keys_dict.get(p)) for p in ["otx", "abuseipdb", "virustotal", "urlhaus"]}

    async def get_configured_status(self) -> Dict[str, Any]:
        """Returns masked status and configuration presence without leaking keys."""
        async with self._async_lock:
            with self._file_lock():
                try:
                    if not os.path.exists(self.vault_file):
                        return {
                            "AlienVault_OTX": mask_key(settings.OTX_API_KEY),
                            "AbuseIPDB": mask_key(settings.ABUSEIPDB_API_KEY),
                            "VirusTotal": mask_key(settings.VIRUSTOTAL_API_KEY),
                            "URLhaus": mask_key(settings.URLHAUS_AUTH_KEY),
                            "is_vault_persistent": False,
                        }
                    master_key = self._get_or_create_master_key()
                    vault_data = self._read_vault_unlocked(master_key)
                    keys = vault_data.get("keys", {})
                    return {
                        "AlienVault_OTX": mask_key(keys.get("otx") or settings.OTX_API_KEY),
                        "AbuseIPDB": mask_key(keys.get("abuseipdb") or settings.ABUSEIPDB_API_KEY),
                        "VirusTotal": mask_key(keys.get("virustotal") or settings.VIRUSTOTAL_API_KEY),
                        "URLhaus": mask_key(keys.get("urlhaus") or settings.URLHAUS_AUTH_KEY),
                        "is_vault_persistent": True,
                        "vault_version": vault_data.get("vault_version", 1),
                        "last_updated": vault_data.get("updated_at"),
                    }
                except Exception as e:
                    logger.warning(f"Could not read vault status: {e}")
                    return {
                        "AlienVault_OTX": mask_key(settings.OTX_API_KEY),
                        "AbuseIPDB": mask_key(settings.ABUSEIPDB_API_KEY),
                        "VirusTotal": mask_key(settings.VIRUSTOTAL_API_KEY),
                        "URLhaus": mask_key(settings.URLHAUS_AUTH_KEY),
                        "is_vault_persistent": False,
                        "error": str(e),
                    }

    def _apply_in_memory(self, keys_dict: Dict[str, str]):
        """Applies decrypted keys to in-memory settings, shared registry, and collectors."""
        from app.services.cti.registry import cti_registry

        otx_val = keys_dict.get("otx", "")
        abuse_val = keys_dict.get("abuseipdb", "")
        vt_val = keys_dict.get("virustotal", "")
        urlhaus_val = keys_dict.get("urlhaus", "")

        settings.OTX_API_KEY = otx_val
        settings.ABUSEIPDB_API_KEY = abuse_val
        settings.VIRUSTOTAL_API_KEY = vt_val
        settings.URLHAUS_AUTH_KEY = urlhaus_val

        cti_registry.apply_keys(
            otx_key=otx_val,
            abuseipdb_key=abuse_val,
            virustotal_key=vt_val,
            urlhaus_key=urlhaus_val,
            sync_full=True
        )

    async def load_and_apply_keys(self):
        """Startup routine: reads decrypted keys and applies them to memory before scheduler starts."""
        if not os.path.exists(self.vault_file):
            logger.info("No persistent CTI Vault found; continuing with environment defaults.")
            return

        try:
            with self._file_lock():
                master_key = self._get_or_create_master_key()
                vault_data = self._read_vault_unlocked(master_key)
                keys_dict = vault_data.get("keys", {})
                self._apply_in_memory(keys_dict)
                loaded_provs = [p for p, v in keys_dict.items() if v]
                logger.info(f"Loaded persistent CTI keys from secure vault for: {loaded_provs}")
        except VaultMasterKeyMissingError as e:
            logger.error(f"CTI Vault startup error (anti-orphan triggered): {e}")
        except VaultIntegrityError as e:
            logger.error(f"CTI Vault startup error (tampering/integrity failure): {e}")
        except Exception as e:
            logger.error(f"Unexpected error loading CTI Vault keys: {e}")


cti_vault = CTIVaultService()
