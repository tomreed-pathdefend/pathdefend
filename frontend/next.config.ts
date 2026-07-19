import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  output: "standalone",
  env: {
    NEXT_PUBLIC_API_URL: process.env.NEXT_PUBLIC_API_URL || "https://api.pathdefend.com/api/v1",
  },
  async headers() {
    return [
      {
        // All dashboard pages — never cache authenticated content
        source: "/(dashboard|scans|attack-paths|templates|report|settings|integrations|members)/:path*",
        headers: [
          { key: "Cache-Control", value: "no-store, must-revalidate" },
        ],
      },
    ];
  },
};

export default nextConfig;
