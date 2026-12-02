import React, { useState } from 'react';
import toast from 'react-hot-toast';
import { Bell, Save, Shield, User as UserIcon } from 'lucide-react';
import { useAuth } from '../hooks/useAuth';
import { getErrorMessage } from '../services/api';
import { updateProfile } from '../services/auth';
import type { NotificationPreferences, Severity } from '../types';

const PREFS_STORAGE_KEY = 'sentinelx_notification_prefs';

const DEFAULT_PREFS: NotificationPreferences = {
  email_critical_alerts: true,
  email_incident_assigned: true,
  email_daily_digest: false,
  slack_webhook_enabled: false,
  slack_webhook_url: '',
  min_severity_notify: 'high',
  auto_ai_triage: true,
};

function loadSavedPrefs(): NotificationPreferences {
  try {
    const raw = localStorage.getItem(PREFS_STORAGE_KEY);
    return raw ? { ...DEFAULT_PREFS, ...JSON.parse(raw) } : DEFAULT_PREFS;
  } catch {
    return DEFAULT_PREFS;
  }
}

export const Settings: React.FC = () => {
  const { user, refreshProfile, token } = useAuth();

  const [fullName, setFullName] = useState(user?.full_name || '');
  const [username, setUsername] = useState(user?.username || '');
  const [department, setDepartment] = useState(
    user?.department || 'SOC Operations'
  );
  const [isSavingProfile, setIsSavingProfile] = useState(false);

  const [prefs, setPrefs] = useState<NotificationPreferences>(loadSavedPrefs);

  const handleSaveProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    if (token === 'demo-session-token') {
      toast.success('Profile preferences updated (offline preview)');
      return;
    }

    setIsSavingProfile(true);
    try {
      await updateProfile({
        full_name: fullName.trim(),
        username: username.trim() || undefined,
        department: department.trim() || undefined,
      });
      await refreshProfile();
      toast.success('Operator profile updated');
    } catch (err) {
      toast.error(getErrorMessage(err, 'Failed to update profile'));
    } finally {
      setIsSavingProfile(false);
    }
  };

  const handleSavePrefs = (e: React.FormEvent) => {
    e.preventDefault();
    localStorage.setItem(PREFS_STORAGE_KEY, JSON.stringify(prefs));
    toast.success('Notification & AI triage preferences saved');
  };

  return (
    <div className="space-y-6 max-w-4xl">
      <div>
        <h2 className="text-xl font-bold text-white">Platform Settings</h2>
        <p className="text-sm text-gray-400">
          Manage your analyst profile, notification channels, and automated AI triage rules
        </p>
      </div>

      {/* User Profile Card */}
      <form onSubmit={handleSaveProfile} className="cyber-card p-6 space-y-5">
        <div className="flex items-center justify-between pb-3 border-b border-gray-800">
          <div className="flex items-center gap-2.5">
            <UserIcon className="w-5 h-5 text-emerald-400" />
            <h3 className="text-base font-semibold text-white">
              Analyst Profile
            </h3>
          </div>
          <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-mono uppercase bg-emerald-500/15 text-emerald-300 border border-emerald-500/30">
            <Shield className="w-3 h-3" />
            {user?.role || 'analyst'}
          </span>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
          <div>
            <label className="block text-xs font-medium uppercase tracking-wider text-gray-400 mb-1.5">
              Full Name
            </label>
            <input
              type="text"
              required
              value={fullName}
              onChange={(e) => setFullName(e.target.value)}
              className="cyber-input"
            />
          </div>

          <div>
            <label className="block text-xs font-medium uppercase tracking-wider text-gray-400 mb-1.5">
              Email Address
            </label>
            <input
              type="email"
              disabled
              value={user?.email || ''}
              className="cyber-input opacity-60 cursor-not-allowed"
            />
          </div>

          <div>
            <label className="block text-xs font-medium uppercase tracking-wider text-gray-400 mb-1.5">
              Username
            </label>
            <input
              type="text"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              className="cyber-input"
            />
          </div>

          <div>
            <label className="block text-xs font-medium uppercase tracking-wider text-gray-400 mb-1.5">
              Team / Unit
            </label>
            <input
              type="text"
              value={department}
              onChange={(e) => setDepartment(e.target.value)}
              className="cyber-input"
            />
          </div>
        </div>

        <div className="flex justify-end">
          <button
            type="submit"
            disabled={isSavingProfile}
            className="cyber-btn-primary"
          >
            <Save className="w-4 h-4" />
            {isSavingProfile ? 'Saving...' : 'Save Profile'}
          </button>
        </div>
      </form>

      {/* Notification Preferences Card */}
      <form onSubmit={handleSavePrefs} className="cyber-card p-6 space-y-5">
        <div className="flex items-center gap-2.5 pb-3 border-b border-gray-800">
          <Bell className="w-5 h-5 text-cyan-400" />
          <h3 className="text-base font-semibold text-white">
            Alerting &amp; AI Triage Preferences
          </h3>
        </div>

        <div className="space-y-4">
          <label className="flex items-center justify-between gap-4 p-3.5 rounded-xl bg-gray-950/60 border border-gray-800 cursor-pointer">
            <div>
              <p className="text-sm font-medium text-white">
                Critical Alert Email Notifications
              </p>
              <p className="text-xs text-gray-400">
                Receive immediate email alerts when critical detections trigger
              </p>
            </div>
            <input
              type="checkbox"
              checked={prefs.email_critical_alerts}
              onChange={(e) =>
                setPrefs({ ...prefs, email_critical_alerts: e.target.checked })
              }
              className="h-4 w-4 rounded border-gray-700 bg-gray-900 text-emerald-500 focus:ring-emerald-500"
            />
          </label>

          <label className="flex items-center justify-between gap-4 p-3.5 rounded-xl bg-gray-950/60 border border-gray-800 cursor-pointer">
            <div>
              <p className="text-sm font-medium text-white">
                Incident Assignment Alerts
              </p>
              <p className="text-xs text-gray-400">
                Notify when an incident or response action is assigned to you
              </p>
            </div>
            <input
              type="checkbox"
              checked={prefs.email_incident_assigned}
              onChange={(e) =>
                setPrefs({ ...prefs, email_incident_assigned: e.target.checked })
              }
              className="h-4 w-4 rounded border-gray-700 bg-gray-900 text-emerald-500 focus:ring-emerald-500"
            />
          </label>

          <label className="flex items-center justify-between gap-4 p-3.5 rounded-xl bg-gray-950/60 border border-gray-800 cursor-pointer">
            <div>
              <p className="text-sm font-medium text-white">
                Automatic AI Explanation Generation
              </p>
              <p className="text-xs text-gray-400">
                Automatically run SentinelX AI triage on newly ingested high/critical alerts
              </p>
            </div>
            <input
              type="checkbox"
              checked={prefs.auto_ai_triage}
              onChange={(e) =>
                setPrefs({ ...prefs, auto_ai_triage: e.target.checked })
              }
              className="h-4 w-4 rounded border-gray-700 bg-gray-900 text-emerald-500 focus:ring-emerald-500"
            />
          </label>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 pt-2">
            <div>
              <label className="block text-xs font-medium uppercase tracking-wider text-gray-400 mb-1.5">
                Minimum Notification Severity
              </label>
              <select
                value={prefs.min_severity_notify}
                onChange={(e) =>
                  setPrefs({
                    ...prefs,
                    min_severity_notify: e.target.value as Severity,
                  })
                }
                className="cyber-select w-full py-2.5"
              >
                <option value="critical">Critical Only</option>
                <option value="high">High &amp; Above</option>
                <option value="medium">Medium &amp; Above</option>
                <option value="low">All Alerts</option>
              </select>
            </div>

            <div>
              <label className="block text-xs font-medium uppercase tracking-wider text-gray-400 mb-1.5">
                Slack Webhook URL (Optional)
              </label>
              <input
                type="url"
                value={prefs.slack_webhook_url || ''}
                onChange={(e) =>
                  setPrefs({
                    ...prefs,
                    slack_webhook_enabled: Boolean(e.target.value),
                    slack_webhook_url: e.target.value,
                  })
                }
                placeholder="https://hooks.slack.com/services/..."
                className="cyber-input font-mono text-xs"
              />
            </div>
          </div>
        </div>

        <div className="flex justify-end">
          <button type="submit" className="cyber-btn-primary">
            <Save className="w-4 h-4" />
            Save Preferences
          </button>
        </div>
      </form>
    </div>
  );
};

export default Settings;
