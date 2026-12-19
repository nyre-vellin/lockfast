import { CANONICAL_SCHEMA } from './schema_data.js';

export const CANONICAL_LIMITS = Object.freeze({ ...CANONICAL_SCHEMA.limits });
export const FIELD_TYPES = Object.freeze([...CANONICAL_SCHEMA.fieldTypes]);
export const ITEM_CATEGORIES = CANONICAL_SCHEMA.categories;

const CATEGORY_ALIASES = Object.freeze({
  secure_note: 'note',
  securenote: 'note',
  credit_card: 'card',
  creditcard: 'card',
  ssh_key: 'ssh',
  sshkey: 'ssh',
  api_credential: 'api',
  apicredential: 'api',
  software_license: 'license',
  softwarelicense: 'license',
  wireless_router: 'wifi',
  wirelessrouter: 'wifi',
  router: 'wifi',
  bank_account: 'bank',
  bankaccount: 'bank',
  wallet: 'crypto_wallet',
  crypto: 'crypto_wallet',
  driver: 'driver_license',
  drivers_license: 'driver_license',
  email: 'email_account',
  medical: 'medical_record',
  outdoor: 'outdoor_license',
  reward: 'reward_program',
  social_security_number: 'ssn',
});

const CATEGORY_MAP = new Map(ITEM_CATEGORIES.map((c) => [c.id, c]));

export function normalizeItemType(raw) {
  if (typeof raw !== 'string') return 'login';
  const clean = raw.trim().toLowerCase().replace(/[\s-]+/g, '_');
  if (!clean) return 'login';
  if (CATEGORY_MAP.has(clean)) return clean;
  return CATEGORY_ALIASES[clean] || 'login';
}

export function getCategoryMeta(typeId) {
  return CATEGORY_MAP.get(typeId) || CATEGORY_MAP.get(normalizeItemType(typeId)) || CATEGORY_MAP.get('login');
}

export function inferEntryType(entry) {
  if (!entry) return 'login';
  if (typeof entry.itemType === 'string' && entry.itemType.trim()) {
    const clean = entry.itemType.trim().toLowerCase().replace(/[\s-]+/g, '_');
    if (CATEGORY_MAP.has(clean)) return clean;
    if (CATEGORY_ALIASES[clean]) return CATEGORY_ALIASES[clean];
  }
  if (entry.hasPasskey || entry.passkeyPresent) return 'passkey';
  if (!entry.url && !entry.username && !entry.hasPassword && !entry.hasTotp && entry.notesPreview) {
    return 'note';
  }
  return 'login';
}

export function cloneTemplateSections(typeId) {
  const cat = getCategoryMeta(typeId);
  return (cat.defaultSections || []).map((sec) => ({
    title: sec.title,
    fields: (sec.fields || []).map((f) => ({ ...f })),
  }));
}
