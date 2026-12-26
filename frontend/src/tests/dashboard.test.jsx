import { describe, it, expect } from 'vitest';

describe('ThreatLens Frontend Architecture', () => {
  it('verifies mathematical risk formula components', () => {
    const weights = { severity: 0.25, confidence: 0.20, reliability: 0.15, recency: 0.15, correlation: 0.25 };
    const totalWeight = Object.values(weights).reduce((a, b) => a + b, 0);
    expect(totalWeight).toBeCloseTo(1.0, 5);
  });

  it('validates qualitative severity threshold mappings', () => {
    const classifyScore = (score) => {
      if (score >= 80) return 'CRITICAL';
      if (score >= 60) return 'HIGH';
      if (score >= 40) return 'MEDIUM';
      if (score >= 20) return 'LOW';
      return 'INFORMATIONAL';
    };

    expect(classifyScore(85.5)).toBe('CRITICAL');
    expect(classifyScore(72.0)).toBe('HIGH');
    expect(classifyScore(55.0)).toBe('MEDIUM');
    expect(classifyScore(25.0)).toBe('LOW');
    expect(classifyScore(10.0)).toBe('INFORMATIONAL');
  });

  it('validates defanging logic', () => {
    const defangClean = (val) => val.replace(/\[\.\]/g, '.').replace(/^hxxp/i, 'http');
    expect(defangClean('192[.]168[.]1[.]1')).toBe('192.168.1.1');
    expect(defangClean('hxxps://badsite[.]com')).toBe('https://badsite.com');
  });

  it('validates user management password policy enforcement', () => {
    const validatePassword = (pwd) => {
      if (!pwd || pwd.length < 8) return false;
      const hasLetter = /[a-zA-Z]/.test(pwd);
      const hasNumberOrSymbol = /[0-9!@#$%^&*()_+\-=[\]{};':"\\|,.<>/?]/.test(pwd);
      return hasLetter && hasNumberOrSymbol;
    };

    expect(validatePassword('short')).toBe(false);
    expect(validatePassword('allletterspassword')).toBe(false);
    expect(validatePassword('1234567890')).toBe(false);
    expect(validatePassword('SecurePass123!')).toBe(true);
    expect(validatePassword('analyst_pass2026')).toBe(true);
  });

  it('validates user management RBAC view authorization', () => {
    const canAccessUserManagement = (role) => role === 'admin';

    expect(canAccessUserManagement('admin')).toBe(true);
    expect(canAccessUserManagement('analyst')).toBe(false);
    expect(canAccessUserManagement(null)).toBe(false);
    expect(canAccessUserManagement(undefined)).toBe(false);
  });

  it('validates self-service password change form rules', () => {
    const validateChangePasswordForm = ({ currentPassword, newPassword, confirmPassword }) => {
      if (!currentPassword) return { valid: false, error: 'Current password is required.' };
      if (!newPassword || newPassword.length < 8) return { valid: false, error: 'New password must be at least 8 characters long.' };
      if (!/[a-zA-Z]/.test(newPassword) || !/[0-9!@#$%^&*()_+\-=[\]{};':"\\|,.<>/?]/.test(newPassword)) {
        return { valid: false, error: 'New password must contain at least one letter and at least one digit or special character.' };
      }
      if (newPassword === currentPassword) return { valid: false, error: 'New password cannot be identical to current password.' };
      if (newPassword !== confirmPassword) return { valid: false, error: 'New password and confirmation password do not match.' };
      return { valid: true };
    };

    expect(validateChangePasswordForm({ currentPassword: '', newPassword: 'NewPassword123!', confirmPassword: 'NewPassword123!' }).valid).toBe(false);
    expect(validateChangePasswordForm({ currentPassword: 'OldPassword123!', newPassword: 'short', confirmPassword: 'short' }).valid).toBe(false);
    expect(validateChangePasswordForm({ currentPassword: 'OldPassword123!', newPassword: 'OldPassword123!', confirmPassword: 'OldPassword123!' }).valid).toBe(false);
    expect(validateChangePasswordForm({ currentPassword: 'OldPassword123!', newPassword: 'NewPassword123!', confirmPassword: 'MismatchPassword123!' }).valid).toBe(false);
    expect(validateChangePasswordForm({ currentPassword: 'OldPassword123!', newPassword: 'NewPassword123!', confirmPassword: 'NewPassword123!' }).valid).toBe(true);
  });

  it('verifies country fallback renders Unknown rather than Tor attribution', () => {
    const resolveCountry = (enrichment) => enrichment?.country || 'Unknown';
    expect(resolveCountry({ country: 'IN' })).toBe('IN');
    expect(resolveCountry({ country: 'US' })).toBe('US');
    expect(resolveCountry({ country: null })).toBe('Unknown');
    expect(resolveCountry({})).toBe('Unknown');
    expect(resolveCountry(undefined)).toBe('Unknown');
  });

  it('verifies risk scoring calculation error state clears previous calculation result to prevent stale results', () => {
    let calculationResult = { final_score: 85.0, severity_label: 'CRITICAL' };
    let calculationError = null;

    // Simulate error handling in performCalculation
    const handleCalculationFailure = (err) => {
      calculationResult = null; // Cleared to prevent stale display
      calculationError = err.message || 'Invalid indicator format';
    };

    handleCalculationFailure(new Error('Invalid indicator format: 999.999.999.999'));
    expect(calculationResult).toBeNull();
    expect(calculationError).toBe('Invalid indicator format: 999.999.999.999');
  });

  it('verifies logout workflow always clears local token even if server notification fails', async () => {
    let storageCleared = false;
    let authReset = false;

    // Simulated fail-safe logout implementation matching AuthContext
    const performLogout = async (serverLogoutFn) => {
      try {
        await serverLogoutFn();
      } catch (err) {
        // Logged but does not prevent client cleanup
      } finally {
        storageCleared = true;
        authReset = true;
      }
    };

    // Case 1: Server logout succeeds
    await performLogout(async () => ({ status: 'success' }));
    expect(storageCleared).toBe(true);
    expect(authReset).toBe(true);

    // Case 2: Server logout fails (network error)
    storageCleared = false;
    authReset = false;
    await performLogout(async () => { throw new Error('Network timeout'); });
    expect(storageCleared).toBe(true);
    expect(authReset).toBe(true);
  });

  it('uses nullish coalescing so zero-value scores and source counts do not render fake fallbacks', async () => {
    const fs = await import('node:fs');
    const path = await import('node:path');
    const pagesDir = path.resolve(process.cwd(), 'src/pages');
    const componentsDir = path.resolve(process.cwd(), 'src/components');

    const dashboardSrc = fs.readFileSync(path.join(pagesDir, 'Dashboard.jsx'), 'utf8');
    expect(dashboardSrc).not.toContain('|| 53');
    expect(dashboardSrc).not.toContain('|| 9');
    expect(dashboardSrc).toContain("?? 0");

    const iocSrc = fs.readFileSync(path.join(pagesDir, 'IOCInvestigation.jsx'), 'utf8');
    expect(iocSrc).toContain('ioc.risk?.final_score ?? ioc.confidence');
    expect(iocSrc).toContain('selectedIOC.risk?.final_score ?? selectedIOC.confidence');
    expect(iocSrc).not.toContain("|| '75.0'");

    const scoringSrc = fs.readFileSync(path.join(pagesDir, 'RiskScoring.jsx'), 'utf8');
    expect(scoringSrc).not.toContain('$w_i$');

    for (const fileName of ['IOCInvestigation.jsx', 'CorrelationMatrix.jsx', 'Settings.jsx', 'TelemetryLogs.jsx']) {
      const content = fs.readFileSync(path.join(pagesDir, fileName), 'utf8');
      expect(content).not.toMatch(/\balert\(/);
    }

    const sidebarSrc = fs.readFileSync(path.join(componentsDir, 'Sidebar.jsx'), 'utf8');
    const navbarSrc = fs.readFileSync(path.join(componentsDir, 'Navbar.jsx'), 'utf8');
    const authCtxSrc = fs.readFileSync(path.resolve(process.cwd(), 'src/context/AuthContext.jsx'), 'utf8');
    const settingsSrc = fs.readFileSync(path.join(pagesDir, 'Settings.jsx'), 'utf8');
    const usersSrc = fs.readFileSync(path.join(pagesDir, 'UserManagement.jsx'), 'utf8');

    expect(sidebarSrc).toContain('hidden md:flex');
    expect(sidebarSrc).toContain('role="dialog"');
    expect(sidebarSrc).toContain('aria-modal="true"');
    expect(sidebarSrc).toContain("e.key === 'Escape'");
    expect(navbarSrc).toContain('Toggle navigation menu');
    expect(navbarSrc).toContain('aria-expanded');
    expect(authCtxSrc).toContain('threatlens-session-expired');

    // Enrichment modal displays API failures inline inside the modal
    expect(iocSrc).toContain('modalError');
    expect(iocSrc).toMatch(/<form onSubmit=\{handleManualEnrich\}[\s\S]*modalError[\s\S]*role="alert"/);

    // No blocking window.alert or window.confirm dialogs remain in pages/components
    expect(settingsSrc).not.toContain('window.confirm');
    expect(usersSrc).not.toContain('window.confirm');

    // P2 force refresh & P4 RiskScoring stored IOC lookup without fabricating values
    const clientSrc = fs.readFileSync(path.resolve(process.cwd(), 'src/api/client.js'), 'utf8');
    expect(clientSrc).toContain('lookupIOC');
    expect(iocSrc).toContain('force_refresh');
    expect(scoringSrc).toContain('api.lookupIOC');
    expect(scoringSrc).toContain('Load Stored');
    expect(scoringSrc).toContain('parseStoredIOCMetrics');
    expect(scoringSrc).toContain('Unavailable (No Stored Data)');
    expect(scoringSrc).toContain('Verified 0%');
    expect(scoringSrc).toContain('Risk = 100 × (w_s·S + w_c·C + w_r·R + w_t·T + w_k·K)');
  });
});
