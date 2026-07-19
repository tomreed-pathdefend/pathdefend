"use client";
import { useState } from "react";
import { Check } from "lucide-react";

const integrations = [
  { id: "aws", name: "Amazon Web Services", connected: true, account: "123456789012" },
  { id: "azure", name: "Microsoft Azure", connected: false, account: null },
  { id: "gcp", name: "Google Cloud Platform", connected: false, account: null },
];

export default function SettingsPage() {
  const [saved, setSaved] = useState(false);
  const [notifications, setNotifications] = useState({ email: true, critical: true, weekly: false });

  function handleSave() {
    setSaved(true);
    setTimeout(() => setSaved(false), 2000);
  }

  return (
    <div className="max-w-2xl">
      <div className="mb-8">
        <h1 className="text-2xl font-bold text-white mb-1">Settings</h1>
        <p className="text-gray-400 text-sm">Manage your account, integrations, and notifications.</p>
      </div>

      {/* Profile */}
      <section className="border border-gray-800 rounded-xl p-6 mb-6" style={{ background: "var(--surface)" }}>
        <h2 className="font-semibold text-white mb-5">Profile</h2>
        <div className="space-y-4">
          <div className="grid grid-cols-2 gap-4">
            <div>
              <label className="block text-sm text-gray-400 mb-1.5">First Name</label>
              <input
                type="text"
                defaultValue="Security"
                className="w-full px-4 py-2.5 rounded-lg border border-gray-700 bg-gray-900 text-white focus:outline-none focus:border-blue-600 text-sm"
              />
            </div>
            <div>
              <label className="block text-sm text-gray-400 mb-1.5">Last Name</label>
              <input
                type="text"
                defaultValue="Admin"
                className="w-full px-4 py-2.5 rounded-lg border border-gray-700 bg-gray-900 text-white focus:outline-none focus:border-blue-600 text-sm"
              />
            </div>
          </div>
          <div>
            <label className="block text-sm text-gray-400 mb-1.5">Email</label>
            <input
              type="email"
              defaultValue="admin@company.com"
              className="w-full px-4 py-2.5 rounded-lg border border-gray-700 bg-gray-900 text-white focus:outline-none focus:border-blue-600 text-sm"
            />
          </div>
        </div>
      </section>

      {/* Cloud Integrations */}
      <section className="border border-gray-800 rounded-xl p-6 mb-6" style={{ background: "var(--surface)" }}>
        <h2 className="font-semibold text-white mb-5">Cloud Integrations</h2>
        <div className="space-y-3">
          {integrations.map((i) => (
            <div key={i.id} className="flex items-center justify-between py-3 border-b border-gray-800 last:border-0">
              <div>
                <div className="text-sm font-medium text-white">{i.name}</div>
                {i.connected && (
                  <div className="text-xs text-gray-500 mt-0.5">Account: {i.account}</div>
                )}
              </div>
              <div className="flex items-center gap-3">
                {i.connected ? (
                  <>
                    <span className="flex items-center gap-1.5 text-xs text-green-400">
                      <Check size={12} /> Connected
                    </span>
                    <button className="text-xs text-gray-500 hover:text-red-400 transition-colors">Disconnect</button>
                  </>
                ) : (
                  <button className="text-xs bg-gray-800 hover:bg-gray-700 text-gray-300 px-3 py-1.5 rounded-lg transition-colors border border-gray-700">
                    Connect
                  </button>
                )}
              </div>
            </div>
          ))}
        </div>
      </section>

      {/* Notifications */}
      <section className="border border-gray-800 rounded-xl p-6 mb-8" style={{ background: "var(--surface)" }}>
        <h2 className="font-semibold text-white mb-5">Notifications</h2>
        <div className="space-y-4">
          {[
            { key: "email", label: "Email notifications", description: "Receive scan completion alerts via email" },
            { key: "critical", label: "Critical path alerts", description: "Immediate alerts for critical attack paths" },
            { key: "weekly", label: "Weekly digest", description: "Weekly summary of your security posture" },
          ].map(({ key, label, description }) => (
            <div key={key} className="flex items-center justify-between">
              <div>
                <div className="text-sm font-medium text-white">{label}</div>
                <div className="text-xs text-gray-500 mt-0.5">{description}</div>
              </div>
              <button
                onClick={() => setNotifications((n) => ({ ...n, [key]: !n[key as keyof typeof n] }))}
                className={`relative w-10 h-5 rounded-full transition-colors ${
                  notifications[key as keyof typeof notifications] ? "bg-blue-600" : "bg-gray-700"
                }`}
              >
                <div className={`absolute top-0.5 w-4 h-4 rounded-full bg-white transition-transform ${
                  notifications[key as keyof typeof notifications] ? "translate-x-5" : "translate-x-0.5"
                }`} />
              </button>
            </div>
          ))}
        </div>
      </section>

      <button
        onClick={handleSave}
        className={`px-6 py-2.5 rounded-lg text-sm font-medium transition-colors ${
          saved ? "bg-green-600 text-white" : "bg-blue-600 hover:bg-blue-500 text-white"
        }`}
      >
        {saved ? "Saved!" : "Save Changes"}
      </button>
    </div>
  );
}
