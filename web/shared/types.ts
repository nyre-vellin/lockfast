import schemaJson from "./schema.json";

export type FieldType =
  | "text"
  | "concealed"
  | "url"
  | "totp"
  | "email"
  | "date"
  | "monthYear"
  | "phone"
  | "address"
  | "sshKey"
  | "reference";

export type CategoryId =
  | "login"
  | "note"
  | "card"
  | "identity"
  | "passkey"
  | "ssh"
  | "api"
  | "license"
  | "wifi"
  | "bank"
  | "password"
  | "document"
  | "crypto_wallet"
  | "database"
  | "driver_license"
  | "email_account"
  | "medical_record"
  | "membership"
  | "outdoor_license"
  | "passport"
  | "reward_program"
  | "server"
  | "ssn";

export type LifecycleState = "active" | "archived" | "trashed";

export interface DefaultFieldDef {
  label: string;
  type: FieldType;
  value: string;
}

export interface DefaultSectionDef {
  title: string;
  fields: DefaultFieldDef[];
}

export interface CategoryDef {
  id: CategoryId;
  label: string;
  plural: string;
  icon: string;
  primaryUserLabel: string;
  primaryUserPlaceholder: string;
  primarySecretLabel: string;
  hasUrl: boolean;
  hasTotp: boolean;
  defaultSections: DefaultSectionDef[];
}

export interface CanonicalLimits {
  title: number;
  username: number;
  url: number;
  folder: number;
  collection: number;
  password: number;
  notes: number;
  totp: number;
  longNotes: number;
  extMeta: number;
  extSec: number;
  sections: number;
  fieldsPerSection: number;
  sectionTitle: number;
  fieldLabel: number;
  fieldValue: number;
  tags: number;
  tagLength: number;
  extraUrls: number;
  pwHistory: number;
}

export interface GeneratorPolicy {
  randomMin: number;
  randomMax: number;
  randomDefault: number;
  passphraseMinWords: number;
  passphraseMaxWords: number;
  passphraseDefaultWords: number;
  pinMin: number;
  pinMax: number;
  pinDefault: number;
}

export interface LockfastSchema {
  schemaVersion: number;
  limits: CanonicalLimits;
  fieldTypes: FieldType[];
  categories: CategoryDef[];
  lifecycleStates: LifecycleState[];
  queryOperators: string[];
  generatorPolicy: GeneratorPolicy;
}

export interface SectionField {
  id?: string;
  label: string;
  type: FieldType;
  value?: string;
  masked?: boolean;
  valueLen?: number;
}

export interface SectionDef {
  title: string;
  fields: SectionField[];
}

export interface ItemSummary {
  id: number;
  uuid: string;
  vaultUuid?: string;
  vaultName?: string;
  namespaceId?: string;
  title: string;
  username: string;
  url: string;
  folder: string;
  collection: string;
  revision: string;
  itemType: CategoryId;
  favorite: boolean;
  archived: boolean;
  trashedAt: number;
  updatedAt: number;
  tags: string[];
  extraUrls: string[];
  hasTotp: boolean;
  hasPasskey: boolean;
}

export interface NamespaceDescriptor {
  id: string;
  name: string;
  kind: "local" | "work" | "enterprise" | string;
  createdAt: number;
}

export interface VaultDescriptor {
  uuid: string;
  namespaceId: string;
  filename: string;
  path: string;
  active: boolean;
  inScope: boolean;
  initialized: boolean;
  unlocked: boolean;
  state: "unlocked" | "locked" | "missing" | "offline" | "corrupt" | string;
  displayName: string | null;
  icon: string | null;
  color: string | null;
  entryCount: number;
  extSchemaVersion: number;
  size: number;
  enrolledAt: number;
}

export interface CollectionDescriptor {
  id: string;
  name: string;
  icon: string;
  createdAt: number;
  vaultUuids: string[];
}

export interface ScopeSelection {
  type: "vault" | "collection" | "all";
  targetId: string;
  activeVaultUuid: string;
}

export interface ScopeSummary {
  totalInScope: number;
  unlockedCount: number;
  lockedCount: number;
  missingCount: number;
  offlineCount: number;
  corruptCount: number;
}

export interface JournalOperation {
  opId: string;
  kind: "copy" | "move";
  srcVaultUuid: string;
  dstVaultUuid: string;
  createdAt: number;
  totalItems: number;
  completedItems: number;
  copiedItems: number;
  verifiedItems: number;
}

export const CANONICAL_SCHEMA = schemaJson as LockfastSchema;
export const CANONICAL_LIMITS = CANONICAL_SCHEMA.limits;
export const VALID_ITEM_TYPES = new Set<string>(CANONICAL_SCHEMA.categories.map((c) => c.id));
export const VALID_FIELD_TYPES = new Set<string>(CANONICAL_SCHEMA.fieldTypes);

const CATEGORY_ALIAS_MAP: Record<string, CategoryId> = {
  secure_note: "note",
  securenote: "note",
  credit_card: "card",
  creditcard: "card",
  ssh_key: "ssh",
  sshkey: "ssh",
  api_credential: "api",
  apicredential: "api",
  software_license: "license",
  softwarelicense: "license",
  wireless_router: "wifi",
  wirelessrouter: "wifi",
  router: "wifi",
  bank_account: "bank",
  bankaccount: "bank",
  wallet: "crypto_wallet",
  crypto: "crypto_wallet",
  driver: "driver_license",
  drivers_license: "driver_license",
  email: "email_account",
  medical: "medical_record",
  outdoor: "outdoor_license",
  reward: "reward_program",
  social_security_number: "ssn",
};

export function normalizeItemType(raw: unknown): CategoryId | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim().toLowerCase().replace(/[\s-]+/g, "_");
  if (!trimmed) return "login";
  if (VALID_ITEM_TYPES.has(trimmed)) return trimmed as CategoryId;
  return CATEGORY_ALIAS_MAP[trimmed] ?? null;
}

export function normalizeFieldType(raw: unknown): FieldType | null {
  if (raw == null || raw === "") return "text";
  if (typeof raw !== "string") return null;
  if (VALID_FIELD_TYPES.has(raw)) return raw as FieldType;
  const lower = raw.trim().toLowerCase();
  if (lower === "string" || lower === "menu") return "text";
  if (lower === "password" || lower === "secret") return "concealed";
  if (lower === "otp") return "totp";
  if (lower === "month_year" || lower === "monthyear") return "monthYear";
  if (lower === "ssh_key" || lower === "sshkey") return "sshKey";
  return null;
}
