import { NotificationIcon } from "./notification-icon";

const paths = {
  assistant:
    "M12 3v4 M10.5 2a1.5 1.5 0 1 0 3 0a1.5 1.5 0 1 0-3 0 M7 7h10a3 3 0 0 1 3 3v8a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2v-8a3 3 0 0 1 3-3 M4 12H2v4h2 M20 12h2v4h-2 M8 12h.01 M16 12h.01 M9 16h6",
  home: "M3 10 12 3 21 10v11h-6v-7H9v7H3z",
  login: "M14 3h6v18h-6 M3 12h12 M10 7l5 5-5 5",
  activity: "M4 4h16v16H4z M10 8l6 4-6 4z",
  monitor: "M2 13h5l3-8 4 15 3-7h5",
  shield: "M12 3 4 7v6c0 5 8 8 8 8s8-3 8-8V7z",
  reports: "M5 3h10l4 4v14H5z M14 3v5h5 M9 12h6 M9 16h6",
  overview: "M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z",
  issues: "M12 8v5 M12 16h.01 M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0",
  explore: "M17 10a7 7 0 1 1-14 0 7 7 0 0 1 14 0 M15 15l6 6",
  traces:
    "M3 5h8 M7 12h10 M13 19h8 M7 5v4a3 3 0 0 0 3 3 M14 12v4a3 3 0 0 0 3 3",
  threats: "M12 3 3 7v5c0 5 9 9 9 9s9-4 9-9V7z M12 8v5 M12 16h.01",
  vulnerabilities:
    "M10.3 4.5 2.5 18a2 2 0 0 0 1.7 3h15.6a2 2 0 0 0 1.7-3L13.7 4.5a2 2 0 0 0-3.4 0 M12 9v5 M12 17h.01",
  protection: "M7 10V7a5 5 0 0 1 10 0v3 M5 10h14v11H5z M12 14v3",
  projects: "M3 6V4h6l2 3h10v13H3z",
  settings:
    "M9 3h6l1 3 3 1 2 5-2 5-3 1-1 3H9l-1-3-3-1-2-5 2-5 3-1z M15.5 12a3.5 3.5 0 1 1-7 0 3.5 3.5 0 0 1 7 0",
} as const;

export type NavigationIconName = keyof typeof paths | "alerts";

export function NavigationIcon({ name }: { name: NavigationIconName }) {
  if (name === "alerts") return <NotificationIcon />;
  return (
    <svg
      width="20"
      height="20"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.7"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d={paths[name]} />
    </svg>
  );
}
