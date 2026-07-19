"use client";
import { useState, useEffect } from "react";
import { Check, Cloud } from "lucide-react";
import { getUserProfile, updateUserProfile, changePassword } from "@/lib/auth";

const NOTIFICATION_KEY = "pd_notifications";
const DEFAULT_NOTIFICATIONS = { email: true, critical: true, weekly: false };

const INTEGRATIONS = [
  { id: "aws", name: "Amazon Web Services", description: "Connect via IAM role" },
  { id: "azure", name: "Microsoft Azure", description: "Connect via Service Principal" },
  { id: "gcp", name: "Google Cloud Platform", description: "Connect via Service Account" },
];

function loadNotifications() {
  try {
    const stored = localStorage.getItem(NOTIFICATION_KEY);
    return stored ? JSON.parse(stored) : DEFAULT_NOTIFICATIONS;
  } catch {
    return DEFAULT_NOTIFICATIONS;
  }
}

export default function SettingsPage() {
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [profileLoading, setProfileLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [saved, setSaved] = useState(false);
  const [profileError, setProfileError] = useState("");

  const [notifications, setNotifications] = useState(DEFAULT_NOTIFICATIONS);

  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [pwSaving, setPwSaving] = useState(false);
  const [pwSaved, setPwSaved] = useState(false);
  const [pwError, setPwError] = useState("");

  useEffect(() => {
    setNotifications(loadNotifications());
    getUserProfile()
      .then(({ email, name }) => {
        setEmail(email);
        setName(name);
      })
      .catch(() => {})
      .finally(() => setProfileLoading(false));
  }, []);

  function handleNotificationToggle(key: keyof typeof notifications) {
    setNotifications((prev) => {
      const updated = { ...prev, [key]: !prev[key] };
      localStorage.setItem(NOTIFICATION_KEY, JSON.stringify(updated));
      return updated;
    });
  }

  async function handleChangePassword() {
    setPwError("");
    if (newPassword !== confirmPassword) { setPwError("New passwords do not match."); return; }
    if (newPassword.length < 12) { setPwError("Password must be at least 12 characters."); return; }
    setPwSaving(true);
    try {
      await changePassword(currentPassword, newPassword);
      setPwSaved(true);
      setCurrentPassword(""); setNewPassword(""); setConfirmPassword("");
      setTimeout(() => setPwSaved(false), 2000);
    } catch (err: unknown) {
      setPwError(err instanceof Error ? err.message : "Failed to change password.");
    } finally {
      setPwSaving(false);
    }
  }

  async function handleSave() {
    setSaving(true);
    setProfileError("");
    try {
      await updateUserProfile(name);
      setSaved(true);
      setTimeout(() => setSaved(false), 2000);
    } catch {
      setProfileError("Failed to save profile. Please try again.");
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="max-w-2xl">
      <div className="mb-8">
        <h1 className="text-2xl font-bold text-gray-900 dark:text-white mb-1">Settings</h1>
        <p className="text-gray-500 dark:text-gray-400 text-sm">Manage your account and notifications.</p>
      </div>

      {/* Profile */}
      <section className="border border-gray-200 dark:border-gray-800 rounded-xl p-6 mb-6" style={{ background: "var(--surface)" }}>
        <h2 className="font-semibold text-gray-900 dark:text-white mb-5">Profile</h2>
        {profileLoading ? (
          <div className="h-20 flex items-center">
            <span className="text-sm text-gray-500">Loading...</span>
          </div>
        ) : (
          <div className="space-y-4">
            <div>
              <label className="block text-sm text-gray-500 dark:text-gray-400 mb-1.5">Full Name</label>
              <input
                type="text"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="Your name"
                className="w-full px-4 py-2.5 rounded-lg border border-gray-300 dark:border-gray-700 bg-gray-50 dark:bg-gray-900 text-gray-900 dark:text-white placeholder-gray-600 focus:outline-none focus:border-blue-600 text-sm"
              />
            </div>
            <div>
              <label className="block text-sm text-gray-500 dark:text-gray-400 mb-1.5">Email</label>
              <input
                type="email"
                value={email}
                readOnly
                className="w-full px-4 py-2.5 rounded-lg border border-gray-200 dark:border-gray-800 bg-gray-900/50 text-gray-500 dark:text-gray-400 text-sm cursor-default"
              />
              <p className="text-xs text-gray-500 dark:text-gray-600 mt-1">Email cannot be changed.</p>
            </div>
            {profileError && <p className="text-red-400 text-sm">{profileError}</p>}
          </div>
        )}
      </section>

      {/* Cloud Integrations */}
      <section className="border border-gray-200 dark:border-gray-800 rounded-xl p-6 mb-6" style={{ background: "var(--surface)" }}>
        <h2 className="font-semibold text-gray-900 dark:text-white mb-1">Cloud Integrations</h2>
        <p className="text-xs text-gray-500 mb-5">Connect your cloud accounts to run real infrastructure scans.</p>
        <div className="space-y-3">
          {INTEGRATIONS.map((integration) => (
            <div key={integration.id} className="flex items-center justify-between py-3 border-b border-gray-200 dark:border-gray-800 last:border-0">
              <div className="flex items-center gap-3">
                <div className="w-8 h-8 rounded-lg bg-white dark:bg-gray-800 flex items-center justify-center">
                  <Cloud size={14} className="text-gray-500 dark:text-gray-400" />
                </div>
                <div>
                  <div className="text-sm font-medium text-gray-900 dark:text-white">{integration.name}</div>
                  <div className="text-xs text-gray-500 mt-0.5">{integration.description}</div>
                </div>
              </div>
              <button
                disabled
                className="text-xs bg-white dark:bg-gray-800 text-gray-500 px-3 py-1.5 rounded-lg border border-gray-300 dark:border-gray-700 cursor-not-allowed"
                title="Coming soon"
              >
                Coming soon
              </button>
            </div>
          ))}
        </div>
      </section>

      {/* Notifications */}
      <section className="border border-gray-200 dark:border-gray-800 rounded-xl p-6 mb-8" style={{ background: "var(--surface)" }}>
        <h2 className="font-semibold text-gray-900 dark:text-white mb-5">Notifications</h2>
        <div className="space-y-4">
          {([
            { key: "email" as const, label: "Email notifications", description: "Receive scan completion alerts via email" },
            { key: "critical" as const, label: "Critical path alerts", description: "Immediate alerts for critical attack paths" },
            { key: "weekly" as const, label: "Weekly digest", description: "Weekly summary of your security posture" },
          ]).map(({ key, label, description }) => (
            <div key={key} className="flex items-center justify-between">
              <div>
                <div className="text-sm font-medium text-gray-900 dark:text-white">{label}</div>
                <div className="text-xs text-gray-500 mt-0.5">{description}</div>
              </div>
              <button
                onClick={() => handleNotificationToggle(key)}
                className={`relative w-10 h-5 rounded-full transition-colors ${
                  notifications[key] ? "bg-blue-600" : "bg-gray-200 dark:bg-gray-700"
                }`}
                aria-label={`Toggle ${label}`}
              >
                <div className={`absolute top-0.5 w-4 h-4 rounded-full bg-white transition-transform ${
                  notifications[key] ? "translate-x-5" : "translate-x-0.5"
                }`} />
              </button>
            </div>
          ))}
        </div>
      </section>

      {/* Change Password */}
      <section className="border border-gray-200 dark:border-gray-800 rounded-xl p-6 mb-8" style={{ background: "var(--surface)" }}>
        <h2 className="font-semibold text-gray-900 dark:text-white mb-5">Change Password</h2>
        <div className="space-y-4">
          {[
            { label: "Current Password", value: currentPassword, set: setCurrentPassword },
            { label: "New Password", value: newPassword, set: setNewPassword },
            { label: "Confirm New Password", value: confirmPassword, set: setConfirmPassword },
          ].map(({ label, value, set }) => (
            <div key={label}>
              <label className="block text-sm text-gray-500 dark:text-gray-400 mb-1.5">{label}</label>
              <input
                type="password"
                value={value}
                onChange={(e) => set(e.target.value)}
                placeholder="••••••••••••"
                className="w-full px-4 py-2.5 rounded-lg border border-gray-300 dark:border-gray-700 bg-gray-50 dark:bg-gray-900 text-gray-900 dark:text-white placeholder-gray-600 focus:outline-none focus:border-blue-600 text-sm"
              />
            </div>
          ))}
          {pwError && <p className="text-red-400 text-sm">{pwError}</p>}
          <button
            onClick={handleChangePassword}
            disabled={pwSaving || !currentPassword || !newPassword || !confirmPassword}
            className={`px-5 py-2.5 rounded-lg text-sm font-medium transition-colors disabled:opacity-50 flex items-center gap-2 ${pwSaved ? "bg-green-600 text-white" : "bg-gray-200 dark:bg-gray-700 hover:bg-gray-600 text-white"}`}
          >
            {pwSaved ? <><Check size={14} /> Changed</> : pwSaving ? "Changing..." : "Change Password"}
          </button>
        </div>
      </section>

      <button
        onClick={handleSave}
        disabled={saving || profileLoading}
        className={`px-6 py-2.5 rounded-lg text-sm font-medium transition-colors disabled:opacity-50 flex items-center gap-2 ${
          saved ? "bg-green-600 text-white" : "bg-blue-600 hover:bg-blue-500 text-white"
        }`}
      >
        {saved ? <><Check size={14} /> Saved</> : saving ? "Saving..." : "Save Changes"}
      </button>
    </div>
  );
}
