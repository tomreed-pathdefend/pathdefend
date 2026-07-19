"use client";
import { useState, useEffect } from "react";
import { Trash2, ChevronDown } from "lucide-react";
import { api, Member } from "@/lib/api";

const ROLE_COLORS: Record<string, string> = {
  owner: "bg-purple-600/20 text-purple-400 border border-purple-600/30",
  admin: "bg-blue-600/20 text-blue-400 border border-blue-600/30",
  analyst: "bg-green-600/20 text-green-400 border border-green-600/30",
  viewer: "bg-gray-200 dark:bg-gray-700 text-gray-500 dark:text-gray-400 border border-gray-600",
};

const STATUS_DOT: Record<string, string> = {
  active: "bg-green-500",
  invited: "bg-amber-400",
  suspended: "bg-red-500",
};

function Avatar({ email }: { email: string }) {
  return (
    <div className="w-8 h-8 rounded-full bg-gray-200 dark:bg-gray-700 flex items-center justify-center text-xs font-semibold text-gray-900 dark:text-white flex-shrink-0">
      {email[0].toUpperCase()}
    </div>
  );
}

export default function MembersPage() {
  const [members, setMembers] = useState<Member[]>([]);
  const [loading, setLoading] = useState(true);
  const [forbidden, setForbidden] = useState(false);
  const [currentId, setCurrentId] = useState<string | null>(null);
  const [currentRole, setCurrentRole] = useState<string | null>(null);

  // Invite form state
  const [inviteEmail, setInviteEmail] = useState("");
  const [inviteRole, setInviteRole] = useState("analyst");
  const [inviting, setInviting] = useState(false);
  const [inviteError, setInviteError] = useState("");

  // Per-row role change state
  const [changingRole, setChangingRole] = useState<string | null>(null);
  const [removing, setRemoving] = useState<string | null>(null);

  useEffect(() => {
    api.getMembers()
      .then((data) => {
        setMembers(data);
        // Identify the current user by checking who has no invited_by (owner) or matching sub
        // The backend returns the caller too — find them by matching the JWT sub via a heuristic:
        // get current user's email from localStorage id token payload
        try {
          const token = localStorage.getItem("access_token");
          if (token) {
            const payload = JSON.parse(atob(token.split(".")[1]));
            const email = payload.email as string | undefined;
            const me = data.find((m) => m.email === email);
            if (me) {
              setCurrentId(me.id);
              setCurrentRole(me.role);
            }
          }
        } catch {
          // ignore decode errors
        }
      })
      .catch((err: Error) => {
        if (err.message.includes("403")) setForbidden(true);
      })
      .finally(() => setLoading(false));
  }, []);

  async function handleInvite(e: React.FormEvent) {
    e.preventDefault();
    setInviteError("");
    setInviting(true);
    try {
      const newMember = await api.inviteMember(inviteEmail, inviteRole);
      setMembers((prev) => [...prev, newMember]);
      setInviteEmail("");
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : "Failed to send invite";
      if (msg.includes("409")) {
        setInviteError("This email is already a member or has a pending invite.");
      } else {
        setInviteError(msg);
      }
    } finally {
      setInviting(false);
    }
  }

  async function handleRoleChange(memberId: string, newRole: string) {
    setChangingRole(memberId);
    try {
      const updated = await api.changeMemberRole(memberId, newRole);
      setMembers((prev) => prev.map((m) => (m.id === updated.id ? updated : m)));
      // If ownership transferred, update currentRole
      if (updated.id === currentId) setCurrentRole(updated.role);
    } catch {
      // silently ignore — row stays unchanged
    } finally {
      setChangingRole(null);
    }
  }

  async function handleRemove(memberId: string) {
    setRemoving(memberId);
    try {
      await api.removeMember(memberId);
      setMembers((prev) => prev.filter((m) => m.id !== memberId));
    } catch {
      // silently ignore
    } finally {
      setRemoving(null);
    }
  }

  const canInvite = currentRole === "owner" || currentRole === "admin";
  const isOwner = currentRole === "owner";

  if (loading) {
    return (
      <div className="flex items-center justify-center h-40">
        <span className="text-gray-500 text-sm">Loading team...</span>
      </div>
    );
  }

  if (forbidden) {
    return (
      <div className="max-w-2xl">
        <div className="mb-8">
          <h1 className="text-2xl font-bold text-gray-900 dark:text-white mb-1">Team</h1>
          <p className="text-gray-500 dark:text-gray-400 text-sm">Manage team members and roles.</p>
        </div>
        <div className="border border-gray-200 dark:border-gray-800 rounded-xl p-8 text-center" style={{ background: "var(--surface)" }}>
          <p className="text-gray-500 dark:text-gray-400 text-sm">You don&apos;t have permission to view team members.</p>
        </div>
      </div>
    );
  }

  return (
    <div className="max-w-3xl">
      <div className="mb-8">
        <h1 className="text-2xl font-bold text-gray-900 dark:text-white mb-1">Team</h1>
        <p className="text-gray-500 dark:text-gray-400 text-sm">Manage team members and roles.</p>
      </div>

      {/* Invite form — admin/owner only */}
      {canInvite && (
        <section className="border border-gray-200 dark:border-gray-800 rounded-xl p-6 mb-6" style={{ background: "var(--surface)" }}>
          <h2 className="font-semibold text-gray-900 dark:text-white mb-4">Invite a team member</h2>
          <form onSubmit={handleInvite} className="flex gap-3 items-end flex-wrap">
            <div className="flex-1 min-w-48">
              <label className="block text-xs text-gray-500 dark:text-gray-400 mb-1.5">Email address</label>
              <input
                type="email"
                required
                value={inviteEmail}
                onChange={(e) => setInviteEmail(e.target.value.toLowerCase())}
                placeholder="colleague@district.edu"
                className="w-full px-3 py-2 rounded-lg border border-gray-300 dark:border-gray-700 bg-gray-50 dark:bg-gray-900 text-gray-900 dark:text-white placeholder-gray-600 focus:outline-none focus:border-blue-600 text-sm"
              />
            </div>
            <div>
              <label className="block text-xs text-gray-500 dark:text-gray-400 mb-1.5">Role</label>
              <div className="relative">
                <select
                  value={inviteRole}
                  onChange={(e) => setInviteRole(e.target.value)}
                  className="appearance-none px-3 py-2 pr-8 rounded-lg border border-gray-300 dark:border-gray-700 bg-gray-50 dark:bg-gray-900 text-gray-900 dark:text-white text-sm focus:outline-none focus:border-blue-600"
                >
                  <option value="admin">Admin</option>
                  <option value="analyst">Analyst</option>
                  <option value="viewer">Viewer</option>
                </select>
                <ChevronDown size={12} className="absolute right-2 top-1/2 -translate-y-1/2 text-gray-500 dark:text-gray-400 pointer-events-none" />
              </div>
            </div>
            <button
              type="submit"
              disabled={inviting}
              className="px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-sm font-medium transition-colors disabled:opacity-50"
            >
              {inviting ? "Sending..." : "Send Invite"}
            </button>
          </form>
          {inviteError && <p className="text-red-400 text-sm mt-3">{inviteError}</p>}
        </section>
      )}

      {/* Member table */}
      <section className="border border-gray-200 dark:border-gray-800 rounded-xl overflow-hidden" style={{ background: "var(--surface)" }}>
        <div className="px-6 py-4 border-b border-gray-200 dark:border-gray-800">
          <h2 className="font-semibold text-gray-900 dark:text-white">{members.length} member{members.length !== 1 ? "s" : ""}</h2>
        </div>
        {members.length === 0 ? (
          <div className="px-6 py-8 text-center text-sm text-gray-500">No members found.</div>
        ) : (
          <table className="w-full">
            <thead>
              <tr className="border-b border-gray-200 dark:border-gray-800">
                <th className="text-left text-xs text-gray-500 font-medium px-6 py-3">Member</th>
                <th className="text-left text-xs text-gray-500 font-medium px-4 py-3">Role</th>
                <th className="text-left text-xs text-gray-500 font-medium px-4 py-3">Status</th>
                <th className="px-4 py-3" />
              </tr>
            </thead>
            <tbody>
              {members.map((m) => {
                const isSelf = m.id === currentId;
                const isTargetOwner = m.role === "owner";
                const canAct = isOwner && !isSelf && !isTargetOwner;
                return (
                  <tr key={m.id} className="border-b border-gray-200 dark:border-gray-800/50 last:border-0 hover:bg-gray-800/20 transition-colors">
                    <td className="px-6 py-4">
                      <div className="flex items-center gap-3">
                        <Avatar email={m.email} />
                        <div>
                          <div className="text-sm text-gray-900 dark:text-white">{m.email}</div>
                          {isSelf && <div className="text-xs text-gray-500 mt-0.5">You</div>}
                        </div>
                      </div>
                    </td>
                    <td className="px-4 py-4">
                      {canAct ? (
                        <div className="relative inline-block">
                          <select
                            value={m.role}
                            disabled={changingRole === m.id}
                            onChange={(e) => handleRoleChange(m.id, e.target.value)}
                            className={`appearance-none text-xs px-2 py-1 pr-6 rounded-full border font-medium cursor-pointer focus:outline-none ${ROLE_COLORS[m.role]} bg-transparent`}
                          >
                            <option value="owner">Owner</option>
                            <option value="admin">Admin</option>
                            <option value="analyst">Analyst</option>
                            <option value="viewer">Viewer</option>
                          </select>
                          <ChevronDown size={10} className="absolute right-1.5 top-1/2 -translate-y-1/2 text-gray-500 dark:text-gray-400 pointer-events-none" />
                        </div>
                      ) : (
                        <span className={`inline-block text-xs px-2 py-1 rounded-full font-medium ${ROLE_COLORS[m.role]}`}>
                          {m.role}
                        </span>
                      )}
                    </td>
                    <td className="px-4 py-4">
                      <div className="flex items-center gap-2">
                        <div className={`w-1.5 h-1.5 rounded-full flex-shrink-0 ${STATUS_DOT[m.status] ?? "bg-gray-500"}`} />
                        <span className="text-xs text-gray-500 dark:text-gray-400 capitalize">{m.status}</span>
                      </div>
                    </td>
                    <td className="px-4 py-4 text-right">
                      {canAct && (
                        <button
                          onClick={() => handleRemove(m.id)}
                          disabled={removing === m.id}
                          className="p-1.5 rounded-lg text-gray-500 dark:text-gray-600 hover:text-red-400 hover:bg-red-400/10 transition-colors disabled:opacity-50"
                          title="Remove member"
                        >
                          <Trash2 size={14} />
                        </button>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </section>
    </div>
  );
}
