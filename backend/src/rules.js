// Transparent, rule-based fraud indicators. They are warnings for human review, never proof.
const FREE = ['gmail.com', 'yahoo.com', 'outlook.com', 'hotmail.com', 'proton.me', 'rediffmail.com'];

export function analyse(o, ctx) {
  const f = [], t = (o.text || '').toLowerCase(), d = (o.hrEmail.split('@')[1] || '').toLowerCase();
  const add = (s, title, why) => f.push({ s, title, why });
  if (ctx.dupe) add(35, 'Duplicate document', 'The same file fingerprint (SHA-256) was already submitted. A hash proves integrity only, not authenticity.');
  if (ctx.blacklisted) add(40, 'Confirmed blacklist match', 'This company is on the admin-confirmed blacklist after investigation.');
  else if (!ctx.verified) add(15, 'Company not verified', 'No admin-verified company record matches this name yet. This is a warning, not proof of fraud.');
  if (FREE.includes(d)) add(15, 'Free email domain', `HR email uses a free provider (${d}). Many real recruiters do too, so this is only a warning.`);
  else if (d && !d.includes(o.company.toLowerCase().split(/\s+/)[0].replace(/[^a-z0-9]/g, ''))) add(10, 'Email domain differs from company name', `Domain ${d} does not contain the company name.`);
  if (/registration fee|security deposit|processing fee|training fee|pay .*(rs|inr|₹|\$)|refundable/.test(t)) add(30, 'Payment request found', 'Text mentions a fee or deposit. Genuine employers do not charge candidates to join.');
  if (/telegram|t\.me\//.test(t)) add(15, 'Telegram communication', 'Offer pushes communication to Telegram.');
  if (o.salary > 50) add(10, 'Unusually high salary', `Stated ${o.salary} LPA is far above typical entry-level pay. Warning only.`);
  if (!t) add(5, 'No readable text', 'OCR is not performed, so text rules were not applied. Provide the offer text for a fuller check.');
  return f;
}
export const score = (f) => Math.min(100, f.reduce((a, x) => a + x.s, 0));
export const category = (s) => (s >= 50 ? 'High' : s >= 25 ? 'Medium' : 'Low');
