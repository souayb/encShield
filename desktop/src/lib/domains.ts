import type { NetFlag, Severity } from "./tauri";
import { registrableDomain } from "./network";

// Findings from the DNS names an app looked up. Names come from the Windows DNS
// cache, so this only works where that cache is readable (not behind Netskope
// and similar clients, which resolve names themselves).

const BROWSERS = new Set(["chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "vivaldi.exe", "iexplore.exe", "msedgewebview2.exe", "arc.exe"]);

/** Registrable domains (or suffixes) by what they are. */
const DYNAMIC_DNS = ["duckdns.org", "no-ip.com", "no-ip.org", "no-ip.biz", "ddns.net", "hopto.org", "zapto.org", "sytes.net", "servebeer.com", "serveftp.com", "dyndns.org", "dynu.net", "freedns.afraid.org", "myftp.biz"];
const TUNNELS = ["ngrok.io", "ngrok-free.app", "ngrok.app", "trycloudflare.com", "serveo.net", "localtunnel.me", "loca.lt", "pinggy.io", "localhost.run"];
const PASTE_AND_DROP = ["pastebin.com", "paste.ee", "hastebin.com", "ghostbin.co", "transfer.sh", "file.io", "temp.sh", "gofile.io", "anonfiles.com", "0x0.st", "catbox.moe"];
const MINING_POOLS = ["supportxmr.com", "minexmr.com", "nanopool.org", "2miners.com", "f2pool.com", "ethermine.org", "hashvault.pro", "moneroocean.stream", "herominers.com", "unmineable.com", "c3pool.com"];
/** Cheap TLDs that turn up disproportionately in abuse reports. Low signal on its own. */
const ABUSED_TLDS = new Set(["top", "xyz", "zip", "mov", "click", "tk", "ml", "ga", "cf", "gq", "buzz", "rest", "cam"]);

function onList(host: string, list: string[]): string | undefined {
  return list.find((d) => host === d || host.endsWith(`.${d}`));
}

/** Shannon entropy in bits per character. */
function entropy(s: string): number {
  const counts = new Map<string, number>();
  for (const ch of s) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let h = 0;
  for (const n of counts.values()) h -= (n / s.length) * Math.log2(n / s.length);
  return h;
}

/**
 * Machine-generated names (domain generation algorithms) look like
 * "kq7vx2mzr9tbw": long, high entropy, few vowels or a digit mix. Only the
 * registrable label is checked, so CDN hashes like d3c33hcgiwev3.cloudfront.net pass.
 */
export function looksGenerated(host: string): boolean {
  const label = registrableDomain(host).split(".")[0];
  if (label.length < 10 || /-/.test(label)) return false;
  const vowels = (label.match(/[aeiou]/g) ?? []).length / label.length;
  const digits = (label.match(/[0-9]/g) ?? []).length / label.length;
  const longestConsonantRun = Math.max(0, ...(label.match(/[bcdfghjklmnpqrstvwxz]+/g) ?? []).map((r) => r.length));
  return entropy(label) >= 3.3 && (vowels < 0.2 || (digits >= 0.2 && digits <= 0.7) || longestConsonantRun >= 6);
}

// ---- watchlist

export type WatchCategory = "adult" | "gambling";

export const WATCH_CATEGORIES: Record<WatchCategory, { label: string; anywhere: string[]; word: string[]; tlds: string[] }> = {
  adult: {
    label: "Adult sites",
    // Distinctive enough to match anywhere in a name.
    anywhere: ["porn", "xvideos", "xhamster", "redtube", "youporn", "onlyfans", "chaturbate", "stripchat", "brazzers", "spankbang", "xnxx", "livejasmin", "bongacams", "camsoda", "fansly", "hentai", "rule34"],
    // Short words that only count as a whole part of the name ("sex-shop", not "essex").
    word: ["sex", "xxx", "nsfw", "nude", "nudes", "adult", "cams", "erotic"],
    tlds: ["xxx", "porn", "sex", "adult"],
  },
  gambling: {
    label: "Gambling",
    anywhere: ["casino", "poker", "betting", "bet365", "pokerstars", "williamhill", "betfair", "unibet", "draftkings", "fanduel", "bwin", "ladbrokes", "paddypower", "sportsbet", "betway"],
    word: ["bet", "bets", "slots", "gamble", "lotto"],
    tlds: ["casino", "bet", "poker"],
  },
};

export interface Watchlist {
  categories: Record<WatchCategory, boolean>;
  /** Your own words or domains; each matches anywhere in a host name, ignoring case. */
  words: string[];
}

export const EMPTY_WATCHLIST: Watchlist = { categories: { adult: false, gambling: false }, words: [] };

/**
 * The watchlist entry a host name matches, or null. `listedAdult` is the core's verdict from the
 * bundled list of about 54,000 adult domains; the keywords below catch the rest.
 */
export function watchMatch(host: string, list: Watchlist, listedAdult = false): { code: string; label: string } | null {
  const h = host.toLowerCase().replace(/\.$/, "");
  const labels = h.split(".");
  const parts = labels.flatMap((l) => l.split(/[-_0-9]+/)).filter(Boolean);
  for (const id of Object.keys(WATCH_CATEGORIES) as WatchCategory[]) {
    if (!list.categories[id]) continue;
    const c = WATCH_CATEGORIES[id];
    if ((id === "adult" && listedAdult) || c.tlds.includes(labels[labels.length - 1]) || c.anywhere.some((w) => h.includes(w)) || parts.some((p) => c.word.includes(p))) {
      return { code: `watch:${id}`, label: c.label };
    }
  }
  const word = list.words.find((w) => w.trim() && h.includes(w.trim().toLowerCase()));
  return word ? { code: `watch:word:${word.trim().toLowerCase()}`, label: `"${word.trim()}"` } : null;
}

/** Findings for one app's connection, from the DNS names that resolved to it. */
export function domainFindings(app: string, hostNames: Iterable<string>, list: Watchlist, adultNames: ReadonlySet<string> = new Set()): NetFlag[] {
  const browser = BROWSERS.has(app.toLowerCase());
  const out = new Map<string, NetFlag>();
  const add = (code: string, severity: Severity, message: string) => out.has(code) || out.set(code, { code, severity, message });

  for (const raw of hostNames) {
    const host = raw.toLowerCase().replace(/\.$/, "");
    let hit: string | undefined;
    if ((hit = onList(host, MINING_POOLS))) add("mining-pool", "high", `Connected to a cryptocurrency mining pool (${hit})`);
    if ((hit = onList(host, DYNAMIC_DNS))) add("dynamic-dns", "medium", `Dynamic DNS host ${host}, often used to reach malware control servers`);
    if ((hit = onList(host, TUNNELS))) add("tunnel", browser ? "info" : "medium", `Tunnelling service ${hit}: reaches or exposes a server hidden behind it`);
    if ((hit = onList(host, PASTE_AND_DROP))) add("paste-site", browser ? "info" : "medium", `${browser ? "Opened" : "A background program contacted"} the paste/file-drop site ${hit}, a common way to fetch payloads or leak data`);
    if (looksGenerated(host)) add("generated-domain", "medium", `Random-looking domain ${host}, typical of malware that generates its server names`);
    if (ABUSED_TLDS.has(host.split(".").pop() ?? "")) add("abused-tld", "info", `Uses the .${host.split(".").pop()} domain ending, common in abuse reports`);
    const watch = watchMatch(host, list, adultNames.has(raw) || adultNames.has(host));
    if (watch) add(watch.code, "medium", `Watchlist (${watch.label}): ${host}`);
  }
  return [...out.values()];
}
