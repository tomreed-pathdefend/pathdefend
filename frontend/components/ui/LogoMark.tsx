import { useId } from "react";

interface Props {
  size?: number;
  className?: string;
}

export default function LogoMark({ size = 32, className = "" }: Props) {
  const id = useId().replace(/:/g, "");
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 512 512"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
    >
      <defs>
        <linearGradient id={`${id}-pdBlue`} x1="114" y1="70" x2="410" y2="438" gradientUnits="userSpaceOnUse">
          <stop offset="0" stopColor="#5BB2FF" />
          <stop offset="0.55" stopColor="#2688FF" />
          <stop offset="1" stopColor="#0B5DDB" />
        </linearGradient>
        <linearGradient id={`${id}-nodeBlue`} x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor="#73C7FF" />
          <stop offset="1" stopColor="#1677F2" />
        </linearGradient>
        <filter id={`${id}-softGlow`} x="-30%" y="-30%" width="160%" height="160%">
          <feGaussianBlur stdDeviation="5" result="blur" />
          <feColorMatrix in="blur" type="matrix" values="0 0 0 0 0.05  0 0 0 0 0.45  0 0 0 0 1  0 0 0 0.45 0" result="glow" />
          <feMerge>
            <feMergeNode in="glow" />
            <feMergeNode in="SourceGraphic" />
          </feMerge>
        </filter>
      </defs>

      {/* P stem */}
      <path
        d="M150 416V126C150 101.7 169.7 82 194 82H279C348.6 82 405 138.4 405 208C405 277.6 348.6 334 279 334H196"
        stroke={`url(#${id}-pdBlue)`} strokeWidth="34" strokeLinecap="round" strokeLinejoin="round"
        filter={`url(#${id}-softGlow)`}
      />

      {/* Inner graph edges */}
      <path d="M213 280L268 246L326 200" stroke="#BFDFFF" strokeWidth="13" strokeLinecap="round" strokeLinejoin="round" />
      <path d="M213 280L244 340" stroke="#BFDFFF" strokeWidth="13" strokeLinecap="round" strokeLinejoin="round" />
      <path d="M213 280L197 224" stroke="#BFDFFF" strokeWidth="13" strokeLinecap="round" strokeLinejoin="round" />

      {/* Nodes */}
      <circle cx="197" cy="224" r="21" fill={`url(#${id}-nodeBlue)`} />
      <circle cx="213" cy="280" r="23" fill={`url(#${id}-nodeBlue)`} />
      <circle cx="268" cy="246" r="20" fill="#EAF5FF" />
      <circle cx="326" cy="200" r="22" fill="#EAF5FF" />
      <circle cx="244" cy="340" r="22" fill="#EAF5FF" />

      {/* Bottom stem node */}
      <circle cx="150" cy="416" r="24" fill="#EAF5FF" />
    </svg>
  );
}
