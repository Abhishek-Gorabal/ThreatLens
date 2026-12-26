import React, { useState, useEffect } from 'react';
import {
  Users,
  UserPlus,
  Shield,
  ShieldAlert,
  UserCheck,
  UserX,
  Lock,
  Mail,
  User,
  KeyRound,
  AlertCircle,
  CheckCircle2,
  Trash2,
  RefreshCw
} from 'lucide-react';
import { api } from '../api/client';
import { useAuth } from '../context/AuthContext';

export default function UserManagement() {
  const { user } = useAuth();
  const isAdmin = user?.role === 'admin';

  const [users, setUsers] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [success, setSuccess] = useState('');
  const [confirmDeleteUsername, setConfirmDeleteUsername] = useState(null);

  // New user form state
  const [showAddForm, setShowAddForm] = useState(false);
  const [newUsername, setNewUsername] = useState('');
  const [newEmail, setNewEmail] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [newRole, setNewRole] = useState('analyst');
  const [creating, setCreating] = useState(false);

  const fetchUsers = async () => {
    setLoading(true);
    setError('');
    try {
      const data = await api.getUsers();
      setUsers(data || []);
    } catch (err) {
      setError(err.message || 'Failed to load user directory.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (isAdmin) {
      fetchUsers();
    }
  }, [isAdmin]);

  const handleCreateUser = async (e) => {
    e.preventDefault();
    setError('');
    setSuccess('');

    // Client-side quick password validation
    if (newPassword.length < 8) {
      setError('Password must be at least 8 characters long.');
      return;
    }
    if (!/[a-zA-Z]/.test(newPassword) || !/[0-9!@#$%^&*()_+\-=[\]{};':"\\|,.<>/?]/.test(newPassword)) {
      setError('Password must contain at least one letter and one number or special character.');
      return;
    }

    setCreating(true);
    try {
      const created = await api.createUser({
        username: newUsername,
        email: newEmail,
        password: newPassword,
        role: newRole
      });
      setSuccess(`Account '${created.username}' created successfully as ${created.role.toUpperCase()}.`);
      setNewUsername('');
      setNewEmail('');
      setNewPassword('');
      setNewRole('analyst');
      setShowAddForm(false);
      fetchUsers();
    } catch (err) {
      setError(err.message || 'Account creation failed.');
    } finally {
      setCreating(false);
    }
  };

  const handleToggleStatus = async (targetUsername, currentStatus) => {
    setError('');
    setSuccess('');
    try {
      const updated = await api.updateUserStatus(targetUsername, {
        is_active: !currentStatus
      });
      setSuccess(`Account '${updated.username}' is now ${updated.is_active ? 'ACTIVE' : 'DEACTIVATED'}.`);
      fetchUsers();
    } catch (err) {
      setError(err.message || 'Failed to update user status.');
    }
  };

  const handleRoleChange = async (targetUsername, currentRole) => {
    setError('');
    setSuccess('');
    const nextRole = currentRole === 'admin' ? 'analyst' : 'admin';
    try {
      const updated = await api.updateUserStatus(targetUsername, {
        role: nextRole
      });
      setSuccess(`Role for '${updated.username}' updated to ${updated.role.toUpperCase()}.`);
      fetchUsers();
    } catch (err) {
      setError(err.message || 'Failed to update user role.');
    }
  };

  const handleDeleteUser = async (targetUsername) => {
    setError('');
    setSuccess('');
    try {
      await api.deleteUser(targetUsername);
      setConfirmDeleteUsername(null);
      setSuccess(`User account '${targetUsername}' was deleted.`);
      fetchUsers();
    } catch (err) {
      setError(err.message || 'Failed to delete account.');
    }
  };

  if (!isAdmin) {
    return (
      <div className="space-y-6">
        <div className="p-6 rounded-2xl bg-rose-950/30 border border-rose-900/60 text-rose-300 flex items-start gap-4">
          <ShieldAlert className="w-8 h-8 text-rose-400 shrink-0 mt-0.5" />
          <div>
            <h2 className="text-lg font-bold text-white mb-1">Administrative Access Required</h2>
            <p className="text-xs text-rose-300/80 leading-relaxed">
              User Management is restricted to SOC Administrators. Your current role is <span className="font-mono font-bold text-cyan-400 uppercase">{user?.role || 'ANALYST'}</span>. Please sign in with an Administrator account to manage accounts, configure roles, or review access directory.
            </p>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2">
            <Users className="w-6 h-6 text-cyan-400" />
            <h1 className="text-2xl font-bold tracking-tight text-white">SOC User & Access Control</h1>
          </div>
          <p className="text-xs text-slate-400 mt-1">
            Admin-controlled account provisioning, RBAC role assignment, and access enforcement.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={fetchUsers}
            disabled={loading}
            className="p-2 rounded-xl bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-300 hover:text-white transition-colors"
            title="Refresh Directory"
          >
            <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin text-cyan-400' : ''}`} />
          </button>
          <button
            onClick={() => setShowAddForm(!showAddForm)}
            className="px-4 py-2 rounded-xl bg-gradient-to-r from-cyan-500 to-blue-600 hover:from-cyan-400 hover:to-blue-500 text-slate-950 font-bold text-xs flex items-center gap-2 shadow-lg shadow-cyan-500/20 transition-all"
          >
            <UserPlus className="w-4 h-4" />
            <span>{showAddForm ? 'Cancel Provisioning' : 'Provision New Account'}</span>
          </button>
        </div>
      </div>

      {/* Notifications */}
      {error && (
        <div className="p-3.5 rounded-xl bg-rose-950/50 border border-rose-800/80 text-rose-300 text-xs flex items-center gap-2.5">
          <AlertCircle className="w-4 h-4 shrink-0 text-rose-400" />
          <span>{error}</span>
        </div>
      )}

      {success && (
        <div className="p-3.5 rounded-xl bg-emerald-950/50 border border-emerald-800/80 text-emerald-300 text-xs flex items-center gap-2.5">
          <CheckCircle2 className="w-4 h-4 shrink-0 text-emerald-400" />
          <span>{success}</span>
        </div>
      )}

      {/* Add New User Panel */}
      {showAddForm && (
        <div className="p-6 rounded-2xl bg-slate-900/80 border border-cyan-800/60 shadow-xl backdrop-blur-xl">
          <div className="flex items-center gap-2 mb-4">
            <UserPlus className="w-5 h-5 text-cyan-400" />
            <h2 className="text-sm font-bold text-white uppercase tracking-wider font-mono">
              Provision New SOC Account
            </h2>
          </div>

          <form onSubmit={handleCreateUser} className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <label className="block text-[11px] font-semibold uppercase tracking-wider text-slate-300 mb-1.5 font-mono">
                Username
              </label>
              <div className="relative">
                <User className="w-4 h-4 text-slate-500 absolute left-3 top-3" />
                <input
                  type="text"
                  value={newUsername}
                  onChange={(e) => setNewUsername(e.target.value)}
                  required
                  placeholder="e.g. analyst_sarah"
                  className="w-full bg-slate-950 border border-slate-800 rounded-xl pl-10 pr-4 py-2.5 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-cyan-500"
                />
              </div>
              <p className="text-[10px] text-slate-500 mt-1">3-30 characters: letters, numbers, underscores, hyphens.</p>
            </div>

            <div>
              <label className="block text-[11px] font-semibold uppercase tracking-wider text-slate-300 mb-1.5 font-mono">
                Email Address
              </label>
              <div className="relative">
                <Mail className="w-4 h-4 text-slate-500 absolute left-3 top-3" />
                <input
                  type="email"
                  value={newEmail}
                  onChange={(e) => setNewEmail(e.target.value)}
                  required
                  placeholder="e.g. sarah@threatlens.soc"
                  className="w-full bg-slate-950 border border-slate-800 rounded-xl pl-10 pr-4 py-2.5 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-cyan-500"
                />
              </div>
              <p className="text-[10px] text-slate-500 mt-1">Unique SOC email address for security alerts.</p>
            </div>

            <div>
              <label className="block text-[11px] font-semibold uppercase tracking-wider text-slate-300 mb-1.5 font-mono">
                Temporary Password
              </label>
              <div className="relative">
                <Lock className="w-4 h-4 text-slate-500 absolute left-3 top-3" />
                <input
                  type="password"
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  required
                  placeholder="Min 8 chars (letters + numbers)"
                  className="w-full bg-slate-950 border border-slate-800 rounded-xl pl-10 pr-4 py-2.5 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-cyan-500"
                />
              </div>
              <p className="text-[10px] text-slate-500 mt-1">Hashed with Bcrypt (work factor 12) before persistence.</p>
            </div>

            <div>
              <label className="block text-[11px] font-semibold uppercase tracking-wider text-slate-300 mb-1.5 font-mono">
                Assigned RBAC Role
              </label>
              <div className="relative">
                <Shield className="w-4 h-4 text-slate-500 absolute left-3 top-3" />
                <select
                  value={newRole}
                  onChange={(e) => setNewRole(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded-xl pl-10 pr-4 py-2.5 text-xs text-white focus:outline-none focus:border-cyan-500"
                >
                  <option value="viewer">Read-Only Viewer (Monitoring & Read-Only)</option>
                  <option value="analyst">Security Analyst (Investigation & Scoring)</option>
                  <option value="admin">SOC Administrator (Keys & User Management)</option>
                </select>
              </div>
              <p className="text-[10px] text-slate-500 mt-1">Enforces role-based API access control.</p>
            </div>

            <div className="md:col-span-2 flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setShowAddForm(false)}
                className="px-4 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-xs font-semibold text-slate-300 transition-colors"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={creating}
                className="px-5 py-2 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs transition-colors flex items-center gap-1.5"
              >
                <KeyRound className="w-3.5 h-3.5" />
                <span>{creating ? 'Hashing & Creating...' : 'Create Account'}</span>
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Directory Table */}
      <div className="rounded-2xl bg-slate-900/60 border border-slate-800 overflow-hidden shadow-xl">
        <div className="p-4 border-b border-slate-800 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Users className="w-4 h-4 text-slate-400" />
            <h2 className="text-xs font-bold uppercase tracking-wider text-slate-300 font-mono">
              Active SOC Accounts Directory ({users.length})
            </h2>
          </div>
          <span className="text-[11px] font-mono text-cyan-400 bg-cyan-950/60 px-2 py-0.5 rounded border border-cyan-800/60">
            Admin Controlled
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-950 text-slate-400 uppercase font-mono text-[10px] tracking-wider border-b border-slate-800">
              <tr>
                <th className="py-3 px-4">User</th>
                <th className="py-3 px-4">Email</th>
                <th className="py-3 px-4">Role</th>
                <th className="py-3 px-4">Status</th>
                <th className="py-3 px-4">Created Date</th>
                <th className="py-3 px-4 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/50">
              {users.map((u) => {
                const isSelf = u.username === user?.username;
                const isUserAdmin = u.role === 'admin';
                const isActive = u.is_active;

                return (
                  <tr key={u.username} className="hover:bg-slate-800/30 transition-colors">
                    <td className="py-3 px-4">
                      <div className="flex items-center gap-2">
                        <div className="w-7 h-7 rounded-lg bg-slate-800 flex items-center justify-center font-bold text-xs text-slate-300 font-mono">
                          {u.username.charAt(0).toUpperCase()}
                        </div>
                        <div>
                          <div className="font-semibold text-white flex items-center gap-1.5">
                            <span>{u.username}</span>
                            {isSelf && (
                              <span className="text-[9px] font-mono font-bold bg-slate-800 text-slate-400 px-1.5 py-0.2 rounded">
                                YOU
                              </span>
                            )}
                          </div>
                        </div>
                      </div>
                    </td>

                    <td className="py-3 px-4 text-slate-300 font-mono text-[11px]">
                      {u.email || '—'}
                    </td>

                    <td className="py-3 px-4">
                      <span className={`inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-bold font-mono tracking-wider ${
                        isUserAdmin
                          ? 'bg-amber-950/80 text-amber-300 border border-amber-800'
                          : 'bg-cyan-950/80 text-cyan-300 border border-cyan-800'
                      }`}>
                        <Shield className="w-3 h-3" />
                        {u.role.toUpperCase()}
                      </span>
                    </td>

                    <td className="py-3 px-4">
                      <span className={`inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-bold font-mono tracking-wider ${
                        isActive
                          ? 'bg-emerald-950/80 text-emerald-300 border border-emerald-800'
                          : 'bg-rose-950/80 text-rose-300 border border-rose-800'
                      }`}>
                        {isActive ? <UserCheck className="w-3 h-3" /> : <UserX className="w-3 h-3" />}
                        {isActive ? 'ACTIVE' : 'DEACTIVATED'}
                      </span>
                    </td>

                    <td className="py-3 px-4 text-slate-400 font-mono text-[11px]">
                      {u.created_at ? new Date(u.created_at).toLocaleDateString() : 'System Default'}
                    </td>

                    <td className="py-3 px-4 text-right">
                      <div className="inline-flex items-center gap-1">
                        {/* Status Toggle Button */}
                        <button
                          type="button"
                          disabled={isSelf}
                          onClick={() => handleToggleStatus(u.username, isActive)}
                          className={`px-2.5 py-1 rounded-lg text-[10px] font-semibold border transition-colors disabled:opacity-40 disabled:cursor-not-allowed ${
                            isActive
                              ? 'bg-rose-950/40 hover:bg-rose-900/60 text-rose-300 border-rose-800/80'
                              : 'bg-emerald-950/40 hover:bg-emerald-900/60 text-emerald-300 border-emerald-800/80'
                          }`}
                          title={isSelf ? 'Cannot deactivate your own active session' : isActive ? 'Deactivate Account' : 'Reactivate Account'}
                        >
                          {isActive ? 'Deactivate' : 'Activate'}
                        </button>

                        {/* Role Toggle Button */}
                        <button
                          type="button"
                          disabled={isSelf}
                          onClick={() => handleRoleChange(u.username, u.role)}
                          className="px-2.5 py-1 rounded-lg text-[10px] font-semibold bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 transition-colors disabled:opacity-40 disabled:cursor-not-allowed"
                          title={isSelf ? 'Cannot modify your own administrator role' : 'Toggle Role (Admin <-> Analyst)'}
                        >
                          {isUserAdmin ? 'Demote' : 'Promote'}
                        </button>

                        {/* Delete Button (inline confirmation) */}
                        {!isSelf && confirmDeleteUsername === u.username ? (
                          <span className="inline-flex items-center gap-1 ml-1">
                            <button
                              type="button"
                              onClick={() => handleDeleteUser(u.username)}
                              className="px-2 py-1 rounded-lg text-[10px] font-semibold bg-rose-600 hover:bg-rose-500 text-white"
                            >
                              Confirm
                            </button>
                            <button
                              type="button"
                              onClick={() => setConfirmDeleteUsername(null)}
                              className="px-2 py-1 rounded-lg text-[10px] font-semibold bg-slate-800 hover:bg-slate-700 text-slate-300"
                            >
                              Cancel
                            </button>
                          </span>
                        ) : (
                          <button
                            type="button"
                            disabled={isSelf}
                            onClick={() => setConfirmDeleteUsername(u.username)}
                            className="p-1 rounded-lg text-slate-500 hover:text-rose-400 hover:bg-rose-950/40 transition-colors disabled:opacity-40 disabled:cursor-not-allowed disabled:hover:text-slate-500 disabled:hover:bg-transparent"
                            title={isSelf ? 'Cannot delete your own account' : 'Delete User'}
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
