import { translate, translations, type Language, type Message } from "./messages";

/** Native and remote services can return diagnostics in any language. Keep those
 * available verbatim while giving known failures a localized explanation. */
export function isPermissionDenied(detail: string): boolean {
  return /\b(?:permission denied|access (?:is )?denied|eacces|eperm)\b/i.test(detail);
}

export function presentError(language: Language, detail: string, fallback: Message = "The operation could not be completed.") {
  if (Object.hasOwn(translations, detail)) {
    return { summary: translate(language, detail as Message), detail: "" };
  }

  const http = /^(Fleet Monitor returned HTTP|Setup returned HTTP|Live bridge error) (\d{3})\.?$/.exec(detail);
  if (http) {
    const message = http[1] === "Fleet Monitor returned HTTP" ? "Fleet Monitor returned HTTP {code}."
      : http[1] === "Setup returned HTTP" ? "Setup returned HTTP {code}." : "Live bridge error {code}";
    return { summary: translate(language, message, { code: http[2] }), detail: "" };
  }
  let message = fallback;
  if (detail.includes("Could not launch Cargo to build the EncShield native helper:") && /\bENOENT\b/.test(detail)) {
    return { summary: translate(language, "The native helper is missing. Build it with Cargo or install the packaged app."), detail };
  }
  if (/^the api refused this token\b/i.test(detail)) message = "The API refused this token. Check that the selected provider accepts it.";
  else if (/^the model declined to analyse this data\b/i.test(detail)) message = "The model declined to analyse this data. Try another model.";
  else if (/^the key or token was rejected\b/i.test(detail)) message = "The key or token was rejected.";
  else if (/^this key or token isn't allowed\b/i.test(detail)) message = "This key or token isn't allowed to do that.";
  else if (/^rate limited by the api\b/i.test(detail)) message = "The API rate limit was reached. Wait and try again.";
  else if (/^couldn't reach the api\b/i.test(detail)) message = "Couldn't reach the API. Check the base URL and your network.";
  else if (/\b(?:timed out|timeout|etimedout)\b/i.test(detail)) message = "The request timed out.";
  else if (isPermissionDenied(detail)) message = "Permission denied.";
  else if (/\b(?:enoent|no such file or directory|file not found)\b/i.test(detail)) message = "The file or folder could not be found.";
  else if (/\b(?:econnrefused|econnreset|failed to fetch|fetch failed|networkerror)\b/i.test(detail)) message = "Connection failed.";
  return { summary: translate(language, message), detail };
}
