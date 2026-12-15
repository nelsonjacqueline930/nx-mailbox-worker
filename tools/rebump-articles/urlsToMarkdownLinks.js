const fs = require('fs');
const normalizeMarkdownLinkDestinations = (content) =>
  content.replace(/\[([^\]]+)\]\(\s*(https?:\/\/[^\s)]+)\s*\)/g, '[$1]($2)');
const unescapeStandaloneMarkdownUrlsAndEmails = (content) =>
  content
    .replace(/(^|[\s(>])([a-z0-9._%+-]+)\\@([a-z0-9.-]+\.[a-z]{2,})(?=\s|$|[),;!?.])/gim, '$1$2@$3')
    .replace(/(^|[\s(>])(https?)\\:\/\//gim, '$1$2://');
const trimMalformedMarkdownLabel = (label) => {
  const trimmedLabel = label.trim();
  const words = trimmedLabel.split(/\s+/).filter(Boolean);
  if (words.length <= 1) return trimmedLabel;
  const titleLikeWord = /^[A-Z0-9][A-Za-z0-9@#:_\-/]*$/;
  const directiveWords = new Set(['See', 'Read', 'Visit', 'Use', 'View', 'Open', 'Check', 'Try', 'Watch', 'Listen']);
  let lastLower = -1;
  for (let i = words.length - 1; i >= 0; i--) { if (/^[a-z]/.test(words[i])) { lastLower = i; break; } }
  if (lastLower >= 0 && lastLower < words.length - 1) return words.slice(lastLower + 1).join(' ');
  if (directiveWords.has(words[0])) {
    const cw = words.slice(1); const c = cw.join(' ');
    if (c && (/[0-9-]/.test(c) || cw.every(w => titleLikeWord.test(w)))) return c;
  }
  return trimmedLabel;
};
const urlsToMarkdownLinks = (content) => {
  const unescapedContent = unescapeStandaloneMarkdownUrlsAndEmails(content);
  const normalizedMarkdownLinks = normalizeMarkdownLinkDestinations(unescapedContent);
  const repairedContent = normalizedMarkdownLinks.replace(
    /(^|[\s(>])([A-Z0-9][A-Za-z0-9@#:_\-/ ]{0,80}?)\)\]\((https?:\/\/[^\s)]+)\)\)?/g,
    (match, prefix, label, href) => {
      const originalLabel = label.trim();
      const trimmedLabel = trimMalformedMarkdownLabel(originalLabel);
      if (!trimmedLabel || trimmedLabel.includes('](')) return match;
      const leadingText = originalLabel.slice(0, Math.max(0, originalLabel.length - trimmedLabel.length)).trimEnd();
      const preservedLeadIn = leadingText ? `${leadingText} ` : '';
      return `${prefix}${preservedLeadIn}[${trimmedLabel}](${href})`;
    }
  );
  const emailPattern = /(^|[\s(>])([a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,})(?=\s|$|[),;!?.])/gim;
  const normalizedContent = repairedContent.replace(emailPattern, (match, prefix, email, offset) => {
    const emailStart = offset + prefix.length;
    const markdownLinkPrefix = repairedContent.slice(Math.max(0, emailStart - 2), emailStart);
    if (markdownLinkPrefix === '](') return match;
    return `${prefix}[${email}](mailto:${email})`;
  });
  const standaloneUrlPattern = /(^|[\s(>])((?:https?:\/\/)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}(?:\/[^\s<>\[\]]*)?)/gim;
  return normalizedContent.replace(standaloneUrlPattern, (match, prefix, rawUrl, offset) => {
    const urlStart = offset + prefix.length;
    const charBeforeUrl = normalizedContent[urlStart - 1] || '';
    const markdownLinkPrefix = normalizedContent.slice(Math.max(0, urlStart - 2), urlStart);
    if (charBeforeUrl === '@') return match;
    if (markdownLinkPrefix === '](') return match;
    const href = rawUrl.startsWith('http://') || rawUrl.startsWith('https://') ? rawUrl : `https://${rawUrl}`;
    return `${prefix}[${rawUrl}](${href})`;
  });
};
module.exports = { urlsToMarkdownLinks };
if (require.main === module) {
  const p = process.argv[2];
  const c = fs.readFileSync(p,'utf8').trim();
  const out = urlsToMarkdownLinks(c);
  console.log('changed:', out !== c, 'len', c.length, out.length);
  if (out !== c) {
    let i=0; while (i<c.length && c[i]===out[i]) i++;
    console.log('first diff at', i);
    console.log('orig :', JSON.stringify(c.slice(Math.max(0,i-100), i+200)));
    console.log('after:', JSON.stringify(out.slice(Math.max(0,i-100), i+200)));
  }
}
