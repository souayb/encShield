import assert from "node:assert/strict";
import test from "node:test";
import { detailMessages } from "./detailMessages";
import { presentError } from "./localizedError";
import { languageNames, resolveLanguage, translate, translations, type Language, type Message } from "./messages";
import { securityDetail } from "./securityLocalization";
import { securityMessages } from "./securityMessages";

const languages = Object.keys(languageNames) as Language[];
const placeholders = (value: string) => [...value.matchAll(/\{\w+\}/g)].map(match => match[0]).sort();

test("each desktop locale includes every message and preserves its variables", () => {
  const keys = Object.keys(translations) as Message[];
  const moreKeys = [...Object.keys(detailMessages), ...Object.keys(securityMessages)];
  assert.equal(new Set(moreKeys).size, moreKeys.length);

  for (const language of languages) {
    for (const message of keys) {
      const result = translate(language, message);
      assert.ok(result.trim(), `${language}: ${message}`);
      assert.deepEqual(placeholders(result), placeholders(message), `${language}: ${message}`);
    }
  }
});

test("regional language preferences select a supported language", () => {
  assert.equal(resolveLanguage(["de-DE", "fr-CA"]), "de");
  assert.equal(resolveLanguage(["it-IT", "fr-CA"]), "fr");
  assert.equal(resolveLanguage(["de-AT"]), "de");
  assert.equal(resolveLanguage(["de-CH"]), "de");
  assert.equal(resolveLanguage(["DE_de"]), "de");
  assert.equal(resolveLanguage(["es-419"]), "es");
  assert.equal(resolveLanguage(["ja-JP"]), "ja");
  assert.equal(resolveLanguage(["zh-CN"]), "zh-Hans");
  assert.equal(resolveLanguage(["it-IT"]), "en");
});

test("German covers command controls, process scans, security checks and localized counts", () => {
  assert.equal(translate("de", "Warning"), "Warnung");
  assert.equal(translate("de", "Lock"), "Sperrmodus");
  assert.equal(translate("de", "Off"), "Aus");
  assert.equal(translate("de", "Scan again"), "Erneut prüfen");
  assert.equal(translate("de", "{count} new alerts", { count: 12345 }), "12.345 neue Warnungen");
  assert.equal(securityDetail("de", "Acme AV is active"), "Acme AV ist aktiv");
});

test("errors localize known guidance and retain unrecognized diagnostics", () => {
  for (const language of languages.filter(language => language !== "en")) {
    const known = "Enter a 32-character hexadecimal trace ID.";
    assert.deepEqual(presentError(language, known), { summary: translate(language, known), detail: "" });
    const diagnostic = "fetch failed: ECONNREFUSED 127.0.0.1:8080";
    assert.deepEqual(presentError(language, diagnostic), { summary: translate(language, "Connection failed."), detail: diagnostic });
    assert.equal(presentError(language, "Fleet Monitor returned HTTP 503.").summary,
      translate(language, "Fleet Monitor returned HTTP {code}.", { code: "503" }));
    const providerDetail = "remote provider diagnostic: code AB32";
    assert.equal(presentError(language, providerDetail).detail, providerDetail);
  }
  assert.deepEqual(presentError("en", "Something happened."), { summary: "The operation could not be completed.", detail: "Something happened." });
});

test("security checks translate known core output without changing names or form data", () => {
  assert.equal(securityDetail("fr", "Last update installed 5 day(s) ago"),
    translate("fr", "Last update installed {days} days ago", { days: 5 }));
  assert.equal(securityDetail("ja", "Acme AV is active"), translate("ja", "{product} is active", { product: "Acme AV" }));
  assert.equal(securityDetail("es", "Unhandled platform diagnostic"), "Unhandled platform diagnostic");
});
