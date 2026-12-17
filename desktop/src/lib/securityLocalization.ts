import { translate, translateKnown, type Language, type Message } from "./messages";

// Accept both singular spellings emitted by older core builds.
const details: readonly [RegExp, Message][] = [
  [/^(.+) is active$/, "{product} is active"],
  [/^Out-of-date definitions: (.+)$/, "Out-of-date definitions: {products}"],
  [/^Definitions are (\d+) day(?:\(s\)|s)? old$/, "Definitions are {days} days old"],
  [/^Firewall is off for: (.+)$/, "Firewall is off for: {profiles}"],
  [/^Unrecognized BitLocker state \((.+)\)$/, "Unrecognized BitLocker state ({state})"],
  [/^Last update installed (\d+) day(?:\(s\)|s)? ago$/, "Last update installed {days} days ago"],
  [/^Definitions updated (\d+) day(?:\(s\)|s)? ago$/, "Definitions updated {days} days ago"],
  [/^Last macOS update installed (\d+) day(?:\(s\)|s)? ago$/, "Last macOS update installed {days} days ago"],
  [/^SIP has a custom configuration \((.+)\)$/, "SIP has a custom configuration ({state})"],
  [/^A password is required after (\d+) minute(?:\(s\)|s)?$/, "A password is required after {minutes} minutes"],
  [/^A password is only required after (\d+) minutes$/, "A password is only required after {minutes} minutes"],
  [/^Logs in as (.+) automatically at startup$/, "Logs in as {user} automatically at startup"],
];

export function securityDetail(language: Language, detail: string): string {
  if (language === "en") return detail;
  for (const [pattern, message] of details) {
    const match = pattern.exec(detail);
    if (!match) continue;
    const field = /\{(\w+)\}/.exec(message)?.[1];
    if (!field) break;
    const value = field === "days" || field === "minutes" ? Number(match[1]) : match[1];
    return translate(language, message, { [field]: value });
  }
  return translateKnown(language, detail);
}
