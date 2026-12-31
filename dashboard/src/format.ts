import type { Severity } from "./api.ts";

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

const LANGUAGES: Record<string, string> = {
  java: "Java",
  kotlin: "Kotlin",
  python: "Python",
  javascript: "JavaScript",
  typescript: "TypeScript",
  c: "C",
  cpp: "C++",
  csharp: "C#",
  go: "Go",
  rust: "Rust",
  php: "PHP",
  lua: "Lua",
  sql: "SQL",
};

export function languageName(id: string): string {
  return LANGUAGES[id] ?? id;
}

const plain = new Intl.NumberFormat("en");
const compact = new Intl.NumberFormat("en", { notation: "compact", maximumFractionDigits: 1 });

export function number(value: number): string {
  return plain.format(value);
}

/** Full below 10,000 and shortened above, for figures that stand alone. */
export function short(value: number): string {
  return Math.abs(value) < 10_000 ? plain.format(value) : compact.format(value);
}

export function count(value: number, noun: string, plural = `${noun}s`): string {
  return `${number(value)} ${value === 1 ? noun : plural}`;
}

/** A working day has eight hours. */
export function effort(minutes: number): string {
  const parts = [
    [Math.floor(minutes / 480), "d"],
    [Math.floor((minutes % 480) / 60), "h"],
    [minutes % 60, "min"],
  ] as const;
  const shown = parts.filter(([n]) => n > 0).slice(0, 2);
  return shown.length ? shown.map(([n, unit]) => `${n} ${unit}`).join(" ") : "0 min";
}

const dateTime = new Intl.DateTimeFormat("en-GB", { dateStyle: "medium", timeStyle: "short" });
const day = new Intl.DateTimeFormat("en-GB", { month: "short", day: "numeric" });

export function date(text: string): string {
  return dateTime.format(new Date(text));
}

export function shortDate(text: string): string {
  return day.format(new Date(text));
}

const relative = new Intl.RelativeTimeFormat("en", { numeric: "auto" });

export function ago(text: string, now = Date.now()): string {
  const seconds = (new Date(text).getTime() - now) / 1000;
  const steps: [Intl.RelativeTimeFormatUnit, number][] = [
    ["year", 31_536_000],
    ["month", 2_592_000],
    ["day", 86_400],
    ["hour", 3600],
    ["minute", 60],
  ];
  for (const [unit, size] of steps) {
    if (Math.abs(seconds) >= size) return relative.format(Math.trunc(seconds / size), unit);
  }
  return "just now";
}

/** `cross-site-scripting` becomes `Cross site scripting`. */
export function label(id: string): string {
  const text = id.replaceAll("-", " ");
  return text.charAt(0).toUpperCase() + text.slice(1);
}

/** Splits a message into text and the code that it quotes in backticks. */
export function quoted(message: string): { text: string; code: boolean }[] {
  const parts = message.split("`");
  // An unpaired backtick is an ordinary character.
  if (parts.length % 2 === 0) parts.push(`${parts.splice(-2, 1)[0]}\`${parts.pop()}`);
  return parts.map((text, i) => ({ text, code: i % 2 === 1 })).filter((p) => p.text !== "");
}

export function duration(milliseconds: number): string {
  if (milliseconds < 1000) return `${Math.max(1, Math.round(milliseconds))} ms`;
  return milliseconds < 60_000 ? `${(milliseconds / 1000).toFixed(1)} s` : `${Math.round(milliseconds / 60_000)} min`;
}
