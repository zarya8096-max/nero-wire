import React from "react";

interface Props {
  type: string;
  size?: number;
  color?: string;
}

/** Category accent color inspired by physical network engineering schematics. */
export function deviceAccentColor(type: string): string {
  switch (type) {
    case "router":
    case "layer3_switch":
      return "#22d3ee";
    case "switch":
      return "#38bdf8";
    case "firewall":
      return "#f97316";
    case "vpn_gateway":
    case "proxy_server":
      return "#eab308";
    case "load_balancer":
      return "#14b8a6";
    case "dns_server":
    case "dhcp_server":
      return "#a3e635";
    case "web_server":
    case "server":
    case "database_server":
    case "container":
      return "#10b981";
    case "internet_simulator":
      return "#94a3b8";
    default:
      return "#cbd5e1";
  }
}

/** Precision geometric SVG schematic symbols for all 17 Nero Wire node types. */
export const DeviceGlyph: React.FC<Props> = ({ type, size = 18, color }) => {
  const stroke = color ?? deviceAccentColor(type);
  const common = {
    fill: "none",
    stroke,
    strokeWidth: 1.6,
    strokeLinecap: "square" as const,
    strokeLinejoin: "miter" as const,
  };

  switch (type) {
    case "router":
      return (
        <svg width={size} height={size} viewBox="0 0 24 24">
          <circle cx="12" cy="12" r="9" {...common} />
          <path d="M12 6v4m0 4v4M6 12h4m4 0h4" {...common} />
          <path d="M10.2 7.8L12 6l1.8 1.8M10.2 16.2L12 18l1.8-1.8M7.8 10.2L6 12l1.8 1.8M16.2 10.2L18 12l-1.8 1.8" {...common} />
        </svg>
      );
    case "switch":
    case "layer3_switch":
      return (
        <svg width={size} height={size} viewBox="0 0 24 24">
          <rect x="3" y="6" width="18" height="12" rx="1.5" {...common} />
          <path d="M7 10h10M15 8l2 2-2 2M17 14H7M9 12l-2 2 2 2" {...common} />
        </svg>
      );
    case "firewall":
      return (
        <svg width={size} height={size} viewBox="0 0 24 24">
          <rect x="3" y="4" width="18" height="16" rx="1" {...common} />
          <path d="M3 9.3h18M3 14.6h18M9 4v5.3M15 4v5.3M12 9.3v5.3M9 14.6V20M15 14.6V20" {...common} />
        </svg>
      );
    case "load_balancer":
      return (
        <svg width={size} height={size} viewBox="0 0 24 24">
          <circle cx="5" cy="12" r="2.2" {...common} />
          <circle cx="19" cy="6" r="2" {...common} />
          <circle cx="19" cy="12" r="2" {...common} />
          <circle cx="19" cy="18" r="2" {...common} />
          <path d="M7.5 12h9.5M7.2 10.8L17 6.8M7.2 13.2L17 17.2" {...common} />
        </svg>
      );
    case "dns_server":
      return (
        <svg width={size} height={size} viewBox="0 0 24 24">
          <circle cx="12" cy="12" r="8.5" {...common} />
          <ellipse cx="12" cy="12" rx="4" ry="8.5" {...common} />
          <path d="M3.5 12h17M5 8h14M5 16h14" {...common} />
        </svg>
      );
    case "dhcp_server":
      return (
        <svg width={size} height={size} viewBox="0 0 24 24">
          <rect x="4" y="4" width="16" height="16" rx="2" {...common} />
          <path d="M8 9h8M8 12.5h5M8 16h7" {...common} />
          <circle cx="16.5" cy="12.5" r="1.2" fill={stroke} />
        </svg>
      );
    case "vpn_gateway":
      return (
        <svg width={size} height={size} viewBox="0 0 24 24">
          <rect x="5" y="11" width="14" height="9" rx="1.5" {...common} />
          <path d="M8 11V8a4 4 0 018 0v3" {...common} />
          <circle cx="12" cy="15.5" r="1.3" fill={stroke} />
        </svg>
      );
    case "proxy_server":
      return (
        <svg width={size} height={size} viewBox="0 0 24 24">
          <path d="M3 12h5m8 0h5M10 7l4 5-4 5" {...common} />
          <rect x="8.5" y="5" width="7" height="14" rx="1" {...common} />
        </svg>
      );
    case "database_server":
      return (
        <svg width={size} height={size} viewBox="0 0 24 24">
          <ellipse cx="12" cy="6" rx="7.5" ry="2.8" {...common} />
          <path d="M4.5 6v12c0 1.5 3.4 2.8 7.5 2.8s7.5-1.3 7.5-2.8V6" {...common} />
          <path d="M4.5 12c0 1.5 3.4 2.8 7.5 2.8s7.5-1.3 7.5-2.8" {...common} />
        </svg>
      );
    case "web_server":
    case "server":
      return (
        <svg width={size} height={size} viewBox="0 0 24 24">
          <rect x="4" y="4" width="16" height="6.5" rx="1" {...common} />
          <rect x="4" y="13.5" width="16" height="6.5" rx="1" {...common} />
          <circle cx="7.5" cy="7.2" r="1" fill={stroke} />
          <circle cx="7.5" cy="16.7" r="1" fill={stroke} />
          <path d="M11 7.2h6M11 16.7h6" {...common} />
        </svg>
      );
    case "container":
      return (
        <svg width={size} height={size} viewBox="0 0 24 24">
          <polygon points="12,3 20,7.5 20,16.5 12,21 4,16.5 4,7.5" {...common} />
          <path d="M12 12l8-4.5M12 12L4 7.5M12 12v9" {...common} />
        </svg>
      );
    case "internet_simulator":
      return (
        <svg width={size} height={size} viewBox="0 0 24 24">
          <path d="M6.5 18h11a4 4 0 00.5-7.9A5.5 5.5 0 007.3 8.4 3.8 3.8 0 006.5 18z" {...common} />
        </svg>
      );
    case "iot_device":
      return (
        <svg width={size} height={size} viewBox="0 0 24 24">
          <rect x="7" y="10" width="10" height="9" rx="1.5" {...common} />
          <path d="M12 10V6M8.5 5.5a5 5 0 017 0M6 3.5a8.5 8.5 0 0112 0" {...common} />
        </svg>
      );
    default:
      return (
        <svg width={size} height={size} viewBox="0 0 24 24">
          <rect x="3" y="4" width="18" height="12" rx="1.5" {...common} />
          <path d="M8 20h8M12 16v4" {...common} />
        </svg>
      );
  }
};
