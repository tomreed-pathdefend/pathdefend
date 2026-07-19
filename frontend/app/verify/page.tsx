"use client";
import { useState, Suspense } from "react";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { verifyEmail } from "@/lib/auth";
import LogoMark from "@/components/ui/LogoMark";

function VerifyForm() {
  const router = useRouter();
  const params = useSearchParams();
  const email = params.get("email") ?? "";

  const [code, setCode] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    setLoading(true);
    try {
      await verifyEmail(email, code);
      router.push("/login?verified=1");
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : "Invalid code. Please try again.";
      setError(msg);
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="min-h-screen flex items-center justify-center px-4" style={{ background: "var(--background)" }}>
      <div className="w-full max-w-md">
        <div className="text-center mb-8">
          <a href="https://pathdefend.com" target="_blank" rel="noopener noreferrer" className="flex items-center justify-center gap-2 mb-4 hover:opacity-80 transition-opacity">
            <LogoMark size={36} />
            <span className="text-2xl font-bold"><span className="text-blue-300">Path</span><span className="text-white">Defend</span></span>
          </a>
          <p className="text-gray-400">Check your email for a verification code</p>
          {email && <p className="text-sm text-blue-400 mt-1">{email}</p>}
        </div>

        <div className="border border-gray-800 rounded-xl p-8" style={{ background: "var(--surface)" }}>
          <form onSubmit={handleSubmit} className="space-y-5">
            <div>
              <label className="block text-sm text-gray-400 mb-1.5">Verification Code</label>
              <input
                type="text"
                value={code}
                onChange={(e) => setCode(e.target.value.trim())}
                required
                placeholder="123456"
                maxLength={6}
                className="w-full px-4 py-2.5 rounded-lg border border-gray-700 bg-gray-900 text-white placeholder-gray-600 focus:outline-none focus:border-blue-600 text-sm tracking-widest text-center text-lg"
              />
            </div>

            {error && <p className="text-red-400 text-sm">{error}</p>}

            <button
              type="submit"
              disabled={loading || code.length < 6}
              className="w-full bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white py-2.5 rounded-lg font-medium text-sm transition-colors"
            >
              {loading ? "Verifying..." : "Verify Email"}
            </button>
          </form>
        </div>

        <p className="text-center text-gray-500 text-sm mt-6">
          Wrong email?{" "}
          <Link href="/register" className="text-blue-400 hover:text-blue-300">
            Go back
          </Link>
        </p>
      </div>
    </div>
  );
}

export default function VerifyPage() {
  return (
    <Suspense>
      <VerifyForm />
    </Suspense>
  );
}
