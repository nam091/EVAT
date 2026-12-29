const PUNCT_NARROW = new Set([".", ",", ":", ";", "'", '"', "!", "|", "`", "·", " ", "\u00a0"]);
const PUNCT_MEDIUM = new Set(["-", "_", "/", "\\", "(", ")", "[", "]", "{", "}", "+", "=", "<", ">", "~"]);
const PUNCT_WIDE = new Set(["@", "#", "%", "&", "*", "×", "→", "…", "•", "—", "–"]);

function charEm(char: string): number {
  if (char === " ") return 0.32;
  if (PUNCT_NARROW.has(char)) return 0.34;
  if (PUNCT_WIDE.has(char)) return char === "→" || char === "…" ? 0.95 : 0.78;
  if (PUNCT_MEDIUM.has(char)) return 0.42;
  const code = char.charCodeAt(0);
  if (code >= 48 && code <= 57) return 0.64;
  if (code >= 65 && code <= 90) return 0.74;
  if (code >= 97 && code <= 122) return 0.59;
  if (code < 128) return 0.6;
  return 0.66;
}

export function measureTextWidth(text: string, fontSize: number, bold = false): number {
  let em = 0;
  for (const char of text) em += charEm(char);
  return Math.ceil(em * fontSize * (bold ? 1.045 : 1));
}

export function truncateToWidth(text: string, maxWidth: number, fontSize: number, bold = false): string {
  if (!text) return "";
  if (measureTextWidth(text, fontSize, bold) <= maxWidth) return text;
  const ellipsis = "…";
  if (measureTextWidth(ellipsis, fontSize, bold) > maxWidth) return "";
  let low = 0;
  let high = text.length;
  while (low < high) {
    const mid = Math.ceil((low + high) / 2);
    const candidate = text.slice(0, mid).trimEnd() + ellipsis;
    if (measureTextWidth(candidate, fontSize, bold) <= maxWidth) low = mid;
    else high = mid - 1;
  }
  const result = text.slice(0, low).trimEnd() + ellipsis;
  return measureTextWidth(result, fontSize, bold) <= maxWidth ? result : ellipsis;
}

export function clampNumber(value: number, min: number, max: number): number {
  return Math.min(max, Math.max(min, value));
}
