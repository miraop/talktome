import express from 'express';
import type { Request, Response } from 'express';
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import dotenv from 'dotenv';

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = 3000;
const UPLOADS_ROOT = path.resolve(__dirname, 'uploads');
const DATA_ROOT = path.resolve(__dirname, 'data');
const ADMIN_AUTH_FILE = path.resolve(DATA_ROOT, 'admin-auth.json');
const SESSION_SECRET_FILE = path.resolve(DATA_ROOT, '.session-secret');
const PAYMENT_LEDGER_FILE = path.resolve(DATA_ROOT, 'payment-verifications.json');
const APP_STORE_FILE = path.resolve(DATA_ROOT, 'app-store.json');
const BOOTSTRAP_ADMIN_EMAIL = 'begumanju94@gmail.com';

fs.mkdirSync(UPLOADS_ROOT, { recursive: true });
fs.mkdirSync(DATA_ROOT, { recursive: true });

function loadOrCreateSessionSecret(): string {
  if (process.env.SESSION_SECRET) {
    return process.env.SESSION_SECRET;
  }
  try {
    if (fs.existsSync(SESSION_SECRET_FILE)) {
      const existing = fs.readFileSync(SESSION_SECRET_FILE, 'utf-8').trim();
      if (existing.length >= 32) {
        return existing;
      }
    }
  } catch {
    // Regenerate below if unreadable
  }
  const generated = crypto.randomBytes(32).toString('hex');
  try {
    fs.writeFileSync(SESSION_SECRET_FILE, generated, { mode: 0o600 });
  } catch {
    // Fallback to in-memory secret if filesystem read-only
  }
  return generated;
}

const SESSION_SECRET = loadOrCreateSessionSecret();

interface FirebaseConfigFile {
  apiKey?: string;
  projectId?: string;
  firestoreDatabaseId?: string;
}

interface StoredAdminAuth {
  username: string;
  passwordSalt: string;
  passwordHash: string;
  updatedAt: string;
}

type PlanId = 'trial' | 'monthly' | 'yearly' | 'premium';
type SubscriptionPlan = 'none' | PlanId;
type SubscriptionStatus = 'inactive' | 'pending' | 'active' | 'expired' | 'revoked';

interface ServerPlanSpec {
  id: PlanId;
  name: string;
  price: number;
  durationDays: number;
  chatUnlocked: boolean;
  voiceCallsUnlocked: boolean;
  videoCallsUnlocked: boolean;
}

const PLAN_CATALOG: Record<PlanId, ServerPlanSpec> = {
  trial: {
    id: 'trial',
    name: 'One Day Trial',
    price: 25,
    durationDays: 1,
    chatUnlocked: true,
    voiceCallsUnlocked: false,
    videoCallsUnlocked: false,
  },
  monthly: {
    id: 'monthly',
    name: 'Monthly',
    price: 99,
    durationDays: 30,
    chatUnlocked: true,
    voiceCallsUnlocked: false,
    videoCallsUnlocked: false,
  },
  yearly: {
    id: 'yearly',
    name: 'Yearly',
    price: 999,
    durationDays: 365,
    chatUnlocked: true,
    voiceCallsUnlocked: false,
    videoCallsUnlocked: false,
  },
  premium: {
    id: 'premium',
    name: 'Premium All Access',
    price: 1999,
    durationDays: 90,
    chatUnlocked: true,
    voiceCallsUnlocked: true,
    videoCallsUnlocked: true,
  },
};

function isPlanId(value: unknown): value is PlanId {
  return value === 'trial' || value === 'monthly' || value === 'yearly' || value === 'premium';
}

function loadFirebaseConfig(): { apiKey: string; projectId: string; databaseId: string } {
  try {
    const configPath = path.resolve(__dirname, 'firebase-applet-config.json');
    const raw = fs.readFileSync(configPath, 'utf-8');
    const parsed = JSON.parse(raw) as FirebaseConfigFile;
    return {
      apiKey: typeof parsed.apiKey === 'string' ? parsed.apiKey : '',
      projectId: typeof parsed.projectId === 'string' ? parsed.projectId : '',
      databaseId: typeof parsed.firestoreDatabaseId === 'string' ? parsed.firestoreDatabaseId : '(default)',
    };
  } catch {
    return { apiKey: '', projectId: '', databaseId: '(default)' };
  }
}

const FIREBASE_CFG = loadFirebaseConfig();
const FIREBASE_API_KEY = FIREBASE_CFG.apiKey;

function hashPasswordScrypt(password: string, saltHex?: string): { salt: string; hash: string } {
  const salt = saltHex || crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return { salt, hash: derived };
}

function timingSafeCompareHex(hexA: string, hexB: string): boolean {
  const a = Buffer.from(hexA, 'hex');
  const b = Buffer.from(hexB, 'hex');
  if (a.length === 0 || a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function normalizePhoneKey(raw: string): string {
  let digits = raw.replace(/\D/g, '');
  if (digits.startsWith('0091') && digits.length >= 14) {
    digits = digits.slice(4);
  } else if (digits.startsWith('910') && digits.length === 13) {
    digits = digits.slice(3);
  } else if (digits.startsWith('91') && digits.length >= 12) {
    digits = digits.slice(2);
  }
  while (digits.startsWith('0') && digits.length > 10) {
    digits = digits.slice(1);
  }
  return digits;
}

function isAtLeast18(dob: string): boolean {
  if (!dob) return false;
  const birth = new Date(dob);
  if (Number.isNaN(birth.getTime())) return false;
  const today = new Date();
  let age = today.getFullYear() - birth.getFullYear();
  const m = today.getMonth() - birth.getMonth();
  if (m < 0 || (m === 0 && today.getDate() < birth.getDate())) {
    age -= 1;
  }
  return age >= 18;
}

function readStoredAdminAuth(): StoredAdminAuth | null {
  try {
    if (!fs.existsSync(ADMIN_AUTH_FILE)) return null;
    const raw = fs.readFileSync(ADMIN_AUTH_FILE, 'utf-8');
    const parsed = JSON.parse(raw) as StoredAdminAuth;
    if (parsed.username && parsed.passwordSalt && parsed.passwordHash) {
      return parsed;
    }
    return null;
  } catch {
    return null;
  }
}

function writeStoredAdminAuth(record: StoredAdminAuth): void {
  if (!ADMIN_AUTH_FILE.startsWith(DATA_ROOT + path.sep)) {
    throw new Error('Invalid admin auth path.');
  }
  fs.writeFileSync(ADMIN_AUTH_FILE, JSON.stringify(record, null, 2), { mode: 0o600 });
}

function isAdminConfigured(): boolean {
  return Boolean(process.env.ADMIN_PASSWORD) || Boolean(readStoredAdminAuth());
}

interface SessionPayload {
  uid: string;
  role: 'user' | 'admin';
  displayName: string;
  phone: string;
  exp: number;
}

function createSignedSessionToken(payload: Omit<SessionPayload, 'exp'>): string {
  const full: SessionPayload = {
    ...payload,
    exp: Date.now() + 90 * 24 * 60 * 60 * 1000,
  };
  const encoded = Buffer.from(JSON.stringify(full)).toString('base64url');
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(encoded).digest('base64url');
  return `${encoded}.${sig}`;
}

function verifySignedSessionToken(token: string): SessionPayload | null {
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [encoded, sig] = parts;
  if (!encoded || !sig) return null;
  const expectedSig = crypto.createHmac('sha256', SESSION_SECRET).update(encoded).digest('base64url');
  const a = Buffer.from(sig);
  const b = Buffer.from(expectedSig);
  if (a.length === 0 || a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return null;
  }
  try {
    const parsed = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf-8')) as SessionPayload;
    if (!parsed.uid || (parsed.role !== 'user' && parsed.role !== 'admin') || !(parsed.exp > Date.now())) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

// Persistent Server Store Types
interface StoredUserRecord {
  uid: string;
  displayName: string;
  username?: string;
  phone: string;
  phoneKey: string;
  email: string;
  avatarUrl: string;
  ageConfirmed18Plus: boolean;
  dateOfBirth: string;
  bio: string;
  subscriptionPlan: SubscriptionPlan;
  subscriptionStatus: SubscriptionStatus;
  subscriptionStartAtMs: number | null;
  subscriptionExpiresAtMs: number | null;
  isBlocked: boolean;
  emailVerified: boolean;
  phoneVerified: boolean;
  browserPushEnabled: boolean;
  privacyHideLastSeen: boolean;
  passwordSalt: string;
  passwordHash: string;
  createdAtMs: number;
  updatedAtMs: number;
}

interface StoredCreatorProfile {
  name: string;
  tagline: string;
  headline: string;
  subheadline: string;
  aboutMe: string;
  personalIntro: string;
  avatarUrl: string;
  coverUrl: string;
  heroImageUrl?: string;
  isOnline: boolean;
  isVerified: boolean;
  is18Plus: boolean;
  followersCount: number;
  subscribersCount?: number;
  customRating?: number;
  customReviewsCount?: number;
  interests: string[];
  voiceCallsEnabled: boolean;
  videoCallsEnabled: boolean;
  callAvailability: 'available' | 'busy' | 'offline';
  activeCallId: string;
  updatedAtMs: number;
}

interface StoredSiteSettings {
  siteName: string;
  upiId: string;
  upiMerchantName: string;
  upiQrUrl: string;
  trialPrice: number;
  monthlyPrice: number;
  yearlyPrice: number;
  premiumPrice: number;
  supportEmail: string;
  contactHandle: string;
  announcement: string;
  allowNewRegistrations: boolean;
  updatedAtMs: number;
}

interface StoredPaymentRequest {
  paymentId: string;
  userId: string;
  userName: string;
  userEmail: string;
  userPhone?: string;
  plan: PlanId;
  amount: number;
  utrNumber: string;
  screenshotUrl: string;
  status: 'pending' | 'approved' | 'rejected';
  adminNote: string;
  reviewedBy: string;
  createdAtMs: number;
  updatedAtMs: number;
}

interface StoredConversation {
  userId: string;
  userName: string;
  userUsername?: string;
  userPhone?: string;
  userAvatar: string;
  lastMessage: string;
  lastMessageType: 'text' | 'image' | 'voice' | 'video' | 'system';
  lastMessageAtMs: number;
  unreadForCreator: number;
  unreadForUser: number;
  userTyping: boolean;
  creatorTyping: boolean;
  userLastSeenMs: number;
  isBlocked: boolean;
  updatedAtMs: number;
}

interface StoredChatMessage {
  id: string;
  senderId: string;
  senderRole: 'user' | 'creator';
  type: 'text' | 'image' | 'voice' | 'video';
  text: string;
  mediaUrl: string;
  voiceDuration: number;
  isRead: boolean;
  deletedBySender: boolean;
  createdAtMs: number;
}

interface StoredIceCandidate {
  candidate: string;
  sdpMid: string;
  sdpMLineIndex: number;
  createdAtMs: number;
}

interface StoredCallSession {
  callId: string;
  callerId: string;
  callerName: string;
  callerAvatar: string;
  calleeRole: 'creator';
  type: 'voice' | 'video';
  status: 'ringing' | 'active' | 'ended' | 'rejected' | 'missed';
  offerSdp: string;
  answerSdp: string;
  durationSeconds: number;
  createdAtMs: number;
  updatedAtMs: number;
}

interface StoredExclusiveItem {
  contentId: string;
  title: string;
  description: string;
  category: 'photos' | 'videos' | 'voice' | 'messages';
  previewTint: string;
  previewUrl: string;
  requiredPlan: 'any' | PlanId;
  isVisible: boolean;
  mediaUrl: string;
  fullText: string;
  durationLabel: string;
  createdAtMs: number;
  updatedAtMs: number;
}

interface StoredReview {
  reviewId: string;
  userId: string;
  userName: string;
  rating: number;
  comment: string;
  verifiedSubscriber: boolean;
  approved: boolean;
  adminReply: string;
  createdAtMs: number;
  updatedAtMs: number;
}

interface StoredNotification {
  notificationId: string;
  recipientId: string;
  type: 'subscription' | 'payment' | 'message' | 'call' | 'announcement' | 'registration' | 'system';
  title: string;
  body: string;
  link: string;
  isRead: boolean;
  createdAtMs: number;
}

interface StoredReport {
  reportId: string;
  reporterId: string;
  reporterEmail: string;
  category: 'abuse' | 'impersonation' | 'payment_support' | 'contact' | 'bug';
  subject: string;
  message: string;
  status: 'open' | 'resolved';
  createdAtMs: number;
}

interface AppStoreData {
  users: Record<string, StoredUserRecord>;
  creatorProfiles: Record<string, StoredCreatorProfile>;
  siteSettings: StoredSiteSettings;
  payments: Record<string, StoredPaymentRequest>;
  conversations: Record<string, StoredConversation>;
  messages: Record<string, StoredChatMessage[]>;
  calls: Record<string, StoredCallSession>;
  callCandidates: Record<string, { offer: StoredIceCandidate[]; answer: StoredIceCandidate[] }>;
  exclusiveContent: Record<string, StoredExclusiveItem>;
  reviews: Record<string, StoredReview>;
  notifications: StoredNotification[];
  reports: Record<string, StoredReport>;
}

const DEFAULT_CREATOR_PROFILE: StoredCreatorProfile = {
  name: 'Priya ❤️',
  tagline: 'Want to Talk to Me Personally? ❤️ Subscribe Now!',
  headline: 'Private Personal Chat with Me ❤️',
  subheadline: 'Real · Personal · Private ❤️',
  aboutMe:
    "I'm Priya... 😘\nI love hot conversations, late night chats and getting to know you personally... 💋",
  personalIntro:
    'Real, personal & private 1:1 moments with Priya ❤️. Unlock private chat, exclusive pics, and direct voice or video access.',
  avatarUrl: '/assets/creator-avatar.png',
  coverUrl: '/assets/creator-cover.png',
  heroImageUrl: '/assets/creator-hero.png',
  isOnline: true,
  isVerified: true,
  is18Plus: true,
  followersCount: 12400,
  subscribersCount: 3800,
  customRating: 4.9,
  customReviewsCount: 1200,
  interests: ['Naughty 😈', 'Flirty ❤️', 'Open-minded 🔥'],
  voiceCallsEnabled: true,
  videoCallsEnabled: true,
  callAvailability: 'available',
  activeCallId: '',
  updatedAtMs: Date.now(),
};

const DEFAULT_SITE_SETTINGS: StoredSiteSettings = {
  siteName: 'TalkToMe ❤️',
  upiId: 'talktome.creator@okaxis',
  upiMerchantName: 'TalkToMe Creator',
  upiQrUrl: '',
  trialPrice: 25,
  monthlyPrice: 99,
  yearlyPrice: 999,
  premiumPrice: 1999,
  supportEmail: 'begumanju94@gmail.com',
  contactHandle: '@talktome.official',
  announcement: 'Plans start at ₹25 One Day Trial. Private Chat & Premium Calls open now.',
  allowNewRegistrations: true,
  updatedAtMs: Date.now(),
};

function createEmptyStore(): AppStoreData {
  return {
    users: {},
    creatorProfiles: { main: { ...DEFAULT_CREATOR_PROFILE } },
    siteSettings: { ...DEFAULT_SITE_SETTINGS },
    payments: {},
    conversations: {},
    messages: {},
    calls: {},
    callCandidates: {},
    exclusiveContent: {},
    reviews: {},
    notifications: [],
    reports: {},
  };
}

function readAppStore(): AppStoreData {
  try {
    if (!fs.existsSync(APP_STORE_FILE)) {
      return createEmptyStore();
    }
    const raw = fs.readFileSync(APP_STORE_FILE, 'utf-8');
    const parsed = JSON.parse(raw) as Partial<AppStoreData>;
    const base = createEmptyStore();
    return {
      users: parsed.users && typeof parsed.users === 'object' ? parsed.users : base.users,
      creatorProfiles:
        parsed.creatorProfiles && typeof parsed.creatorProfiles === 'object' && parsed.creatorProfiles.main
          ? parsed.creatorProfiles
          : base.creatorProfiles,
      siteSettings:
        parsed.siteSettings && typeof parsed.siteSettings === 'object'
          ? { ...base.siteSettings, ...parsed.siteSettings }
          : base.siteSettings,
      payments: parsed.payments && typeof parsed.payments === 'object' ? parsed.payments : base.payments,
      conversations:
        parsed.conversations && typeof parsed.conversations === 'object' ? parsed.conversations : base.conversations,
      messages: parsed.messages && typeof parsed.messages === 'object' ? parsed.messages : base.messages,
      calls: parsed.calls && typeof parsed.calls === 'object' ? parsed.calls : base.calls,
      callCandidates:
        parsed.callCandidates && typeof parsed.callCandidates === 'object'
          ? parsed.callCandidates
          : base.callCandidates,
      exclusiveContent:
        parsed.exclusiveContent && typeof parsed.exclusiveContent === 'object'
          ? parsed.exclusiveContent
          : base.exclusiveContent,
      reviews: parsed.reviews && typeof parsed.reviews === 'object' ? parsed.reviews : base.reviews,
      notifications: Array.isArray(parsed.notifications) ? parsed.notifications : base.notifications,
      reports: parsed.reports && typeof parsed.reports === 'object' ? parsed.reports : base.reports,
    };
  } catch {
    return createEmptyStore();
  }
}

function writeAppStore(store: AppStoreData): void {
  if (!APP_STORE_FILE.startsWith(DATA_ROOT + path.sep)) {
    throw new Error('Invalid store path.');
  }
  const tmpPath = `${APP_STORE_FILE}.tmp`;
  fs.writeFileSync(tmpPath, JSON.stringify(store, null, 2), { mode: 0o600 });
  fs.renameSync(tmpPath, APP_STORE_FILE);
}

function sanitizeUser(u: StoredUserRecord) {
  return {
    uid: u.uid,
    displayName: u.displayName,
    username: u.username || '',
    phone: u.phone,
    email: u.email || '',
    avatarUrl: u.avatarUrl,
    ageConfirmed18Plus: u.ageConfirmed18Plus,
    dateOfBirth: u.dateOfBirth,
    bio: u.bio,
    subscriptionPlan: u.subscriptionPlan,
    subscriptionStatus: u.subscriptionStatus,
    subscriptionStartAtMs: u.subscriptionStartAtMs,
    subscriptionExpiresAtMs: u.subscriptionExpiresAtMs,
    isBlocked: u.isBlocked,
    emailVerified: true,
    phoneVerified: u.phoneVerified,
    browserPushEnabled: u.browserPushEnabled,
    privacyHideLastSeen: u.privacyHideLastSeen,
    createdAtMs: u.createdAtMs,
    updatedAtMs: u.updatedAtMs,
  };
}

function computeServerEntitlements(u: StoredUserRecord | null) {
  if (!u) {
    return {
      active: false,
      isExpired: false,
      plan: 'none' as SubscriptionPlan,
      chatUnlocked: false,
      voiceCallsUnlocked: false,
      videoCallsUnlocked: false,
      expiresAtMs: 0,
    };
  }
  const now = Date.now();
  const expMs = u.subscriptionExpiresAtMs ?? 0;
  if (u.isBlocked || u.subscriptionStatus !== 'active' || !isPlanId(u.subscriptionPlan) || !(expMs > now)) {
    const isExpired =
      u.subscriptionStatus === 'expired' ||
      u.subscriptionStatus === 'revoked' ||
      (u.subscriptionStatus === 'active' && expMs > 0 && expMs <= now);
    return {
      active: false,
      isExpired,
      plan: 'none' as SubscriptionPlan,
      chatUnlocked: false,
      voiceCallsUnlocked: false,
      videoCallsUnlocked: false,
      expiresAtMs: expMs,
    };
  }
  const spec = PLAN_CATALOG[u.subscriptionPlan];
  return {
    active: true,
    isExpired: false,
    plan: spec.id as SubscriptionPlan,
    chatUnlocked: spec.chatUnlocked,
    voiceCallsUnlocked: spec.voiceCallsUnlocked,
    videoCallsUnlocked: spec.videoCallsUnlocked,
    expiresAtMs: expMs,
  };
}

function appendNotification(
  store: AppStoreData,
  input: Omit<StoredNotification, 'notificationId' | 'isRead' | 'createdAtMs'>
) {
  const notif: StoredNotification = {
    notificationId: `notif_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`,
    recipientId: input.recipientId,
    type: input.type,
    title: input.title.slice(0, 120),
    body: input.body.slice(0, 500),
    link: input.link.slice(0, 200),
    isRead: false,
    createdAtMs: Date.now(),
  };
  store.notifications.unshift(notif);
  if (store.notifications.length > 500) {
    store.notifications = store.notifications.slice(0, 500);
  }
}

// Seed creatorProfile/main and siteSettings/main from public Firestore once if app-store.json does not exist yet
async function seedFromPublicFirestoreIfFirstRun(): Promise<void> {
  if (fs.existsSync(APP_STORE_FILE) || !FIREBASE_CFG.projectId) {
    return;
  }
  const store = readAppStore();
  try {
    const base = `https://firestore.googleapis.com/v1/projects/${encodeURIComponent(
      FIREBASE_CFG.projectId
    )}/databases/${encodeURIComponent(FIREBASE_CFG.databaseId)}/documents`;

    const cpResp = await fetch(`${base}/creatorProfile/main`);
    if (cpResp.ok) {
      const cpDoc = (await cpResp.json()) as {
        fields?: Record<
          string,
          {
            stringValue?: string;
            booleanValue?: boolean;
            integerValue?: string;
            arrayValue?: { values?: Array<{ stringValue?: string }> };
          }
        >;
      };
      const f = cpDoc.fields;
      const remoteName = f?.name?.stringValue || '';
      const isLegacyAnaya = remoteName.toLowerCase().includes('anaya');
      if (f && !isLegacyAnaya) {
        const interests =
          f.interests?.arrayValue?.values
            ?.map((v) => v.stringValue || '')
            .filter(Boolean) || store.creatorProfiles.main.interests;
        store.creatorProfiles.main = {
          ...store.creatorProfiles.main,
          name: remoteName || store.creatorProfiles.main.name,
          tagline: f.tagline?.stringValue || store.creatorProfiles.main.tagline,
          headline: f.headline?.stringValue || store.creatorProfiles.main.headline,
          subheadline: f.subheadline?.stringValue || store.creatorProfiles.main.subheadline,
          aboutMe: f.aboutMe?.stringValue || store.creatorProfiles.main.aboutMe,
          personalIntro: f.personalIntro?.stringValue || store.creatorProfiles.main.personalIntro,
          avatarUrl: f.avatarUrl?.stringValue || store.creatorProfiles.main.avatarUrl,
          coverUrl: f.coverUrl?.stringValue || store.creatorProfiles.main.coverUrl,
          isOnline: f.isOnline?.booleanValue ?? true,
          isVerified: f.isVerified?.booleanValue ?? true,
          is18Plus: f.is18Plus?.booleanValue ?? true,
          followersCount: Number(f.followersCount?.integerValue || store.creatorProfiles.main.followersCount),
          interests,
          voiceCallsEnabled: f.voiceCallsEnabled?.booleanValue ?? true,
          videoCallsEnabled: f.videoCallsEnabled?.booleanValue ?? true,
          callAvailability:
            (f.callAvailability?.stringValue as 'available' | 'busy' | 'offline') || 'available',
          activeCallId: f.activeCallId?.stringValue || '',
          updatedAtMs: Date.now(),
        };
      }
    }

    const wsResp = await fetch(`${base}/siteSettings/main`);
    if (wsResp.ok) {
      const wsDoc = (await wsResp.json()) as {
        fields?: Record<string, { stringValue?: string; booleanValue?: boolean }>;
      };
      const f = wsDoc.fields;
      if (f) {
        store.siteSettings = {
          ...store.siteSettings,
          siteName: f.siteName?.stringValue || store.siteSettings.siteName,
          upiId: f.upiId?.stringValue || store.siteSettings.upiId,
          upiMerchantName: f.upiMerchantName?.stringValue || store.siteSettings.upiMerchantName,
          upiQrUrl: f.upiQrUrl?.stringValue || '',
          supportEmail: f.supportEmail?.stringValue || store.siteSettings.supportEmail,
          contactHandle: f.contactHandle?.stringValue || store.siteSettings.contactHandle,
          allowNewRegistrations: f.allowNewRegistrations?.booleanValue ?? true,
          updatedAtMs: Date.now(),
        };
      }
    }
  } catch {
    // Fallback to defaults if Firestore unreachable
  }
  writeAppStore(store);
}

const ALLOWED_CATEGORIES = new Set(['payment', 'chat', 'voice', 'avatar', 'exclusive', 'qr']);

const MIME_TO_EXT: Record<string, string> = {
  'image/jpeg': 'jpg',
  'image/jpg': 'jpg',
  'image/png': 'png',
  'image/webp': 'webp',
  'image/gif': 'gif',
  'audio/webm': 'webm',
  'audio/ogg': 'ogg',
  'audio/mp4': 'm4a',
  'audio/mpeg': 'mp3',
  'audio/wav': 'wav',
  'video/mp4': 'mp4',
  'video/webm': 'webm',
  'video/quicktime': 'mov',
  'video/x-matroska': 'mkv',
};

const MAX_UPLOAD_BYTES = 15 * 1024 * 1024;

interface VerifiedCaller {
  uid: string;
  role: 'user' | 'admin';
  displayName: string;
  phone: string;
}

interface PaymentAuditEntry {
  paymentId: string;
  userId: string;
  plan: PlanId;
  amount: number;
  utrNumber: string;
  status: 'pending' | 'approved' | 'rejected';
  verifiedBy?: string;
  updatedAt: string;
}

function readPaymentLedger(): Record<string, PaymentAuditEntry> {
  try {
    if (!fs.existsSync(PAYMENT_LEDGER_FILE)) return {};
    const raw = fs.readFileSync(PAYMENT_LEDGER_FILE, 'utf-8');
    const parsed = JSON.parse(raw) as Record<string, PaymentAuditEntry>;
    return parsed && typeof parsed === 'object' ? parsed : {};
  } catch {
    return {};
  }
}

function writePaymentLedger(ledger: Record<string, PaymentAuditEntry>): void {
  if (!PAYMENT_LEDGER_FILE.startsWith(DATA_ROOT + path.sep)) {
    throw new Error('Invalid payment ledger path.');
  }
  fs.writeFileSync(PAYMENT_LEDGER_FILE, JSON.stringify(ledger, null, 2), { mode: 0o600 });
}

const rateLimitMap = new Map<string, { count: number; resetAt: number }>();

function checkRateLimit(key: string, maxPerMinute: number): boolean {
  const now = Date.now();
  const entry = rateLimitMap.get(key);
  if (!entry || now > entry.resetAt) {
    rateLimitMap.set(key, { count: 1, resetAt: now + 60_000 });
    return true;
  }
  if (entry.count >= maxPerMinute) {
    return false;
  }
  entry.count += 1;
  return true;
}

async function verifyBearerCaller(authHeader: string | undefined): Promise<VerifiedCaller | null> {
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return null;
  }
  const token = authHeader.slice('Bearer '.length).trim();
  if (!token) return null;

  // 1. Check server-signed session token
  const session = verifySignedSessionToken(token);
  if (session) {
    return {
      uid: session.uid,
      role: session.role,
      displayName: session.displayName,
      phone: session.phone,
    };
  }

  // 2. Optional fallback for Firebase ID tokens if present
  if (!FIREBASE_API_KEY) return null;
  try {
    const resp = await fetch(
      `https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${encodeURIComponent(FIREBASE_API_KEY)}`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ idToken: token }),
      }
    );
    if (!resp.ok) return null;
    const data = (await resp.json()) as {
      users?: Array<{ localId?: string; email?: string; emailVerified?: boolean; displayName?: string }>;
    };
    const fbUser = data.users?.[0];
    if (!fbUser?.localId) return null;
    const isBootAdmin = fbUser.email?.toLowerCase() === BOOTSTRAP_ADMIN_EMAIL && Boolean(fbUser.emailVerified);
    return {
      uid: fbUser.localId,
      role: isBootAdmin ? 'admin' : 'user',
      displayName: fbUser.displayName || 'Member',
      phone: '',
    };
  } catch {
    return null;
  }
}

function verifyAdminPasswordMatch(identifier: string, password: string): { matched: boolean; username: string } {
  const normalized = identifier.trim().toLowerCase();
  if (!normalized || !password) return { matched: false, username: '' };

  const stored = readStoredAdminAuth();
  if (stored) {
    const candidate = hashPasswordScrypt(password, stored.passwordSalt).hash;
    const isMatch =
      (normalized === stored.username.toLowerCase() || normalized === BOOTSTRAP_ADMIN_EMAIL) &&
      timingSafeCompareHex(candidate, stored.passwordHash);
    if (isMatch) {
      return { matched: true, username: stored.username };
    }
  }

  const envPass = process.env.ADMIN_PASSWORD || '';
  if (envPass) {
    const envUser = (process.env.ADMIN_USERNAME || BOOTSTRAP_ADMIN_EMAIL).trim().toLowerCase();
    const targetHash = hashPasswordScrypt(envPass, 'env_static_salt').hash;
    const candidateHash = hashPasswordScrypt(password, 'env_static_salt').hash;
    const ok =
      (normalized === envUser || normalized === BOOTSTRAP_ADMIN_EMAIL) &&
      timingSafeCompareHex(candidateHash, targetHash);
    return { matched: ok, username: envUser };
  }

  return { matched: false, username: '' };
}

async function startServer(): Promise<void> {
  await seedFromPublicFirestoreIfFirstRun();

  const app = express();
  app.disable('x-powered-by');
  app.use(express.json({ limit: '22mb' }));

  // Health check
  app.get('/api/health', (_req: Request, res: Response) => {
    res.json({ ok: true, service: 'talktome' });
  });

  // Public bootstrap data (never exposes user PII, payments, or private messages)
  app.get('/api/bootstrap', (_req: Request, res: Response) => {
    const store = readAppStore();
    const creatorsList = Object.entries(store.creatorProfiles).map(([id, data]) => ({ id, ...data }));
    const exclusivePreviews = Object.values(store.exclusiveContent)
      .filter((item) => item.isVisible)
      .sort((a, b) => b.createdAtMs - a.createdAtMs)
      .map((item) => ({
        contentId: item.contentId,
        title: item.title,
        description: item.description,
        category: item.category,
        previewTint: item.previewTint,
        previewUrl: item.previewUrl,
        requiredPlan: item.requiredPlan,
        isVisible: item.isVisible,
        createdAtMs: item.createdAtMs,
      }));
    const approvedReviews = Object.values(store.reviews)
      .filter((r) => r.approved)
      .sort((a, b) => b.createdAtMs - a.createdAtMs);

    res.json({
      creatorProfile: store.creatorProfiles.main || DEFAULT_CREATOR_PROFILE,
      creators: creatorsList,
      siteSettings: store.siteSettings,
      exclusivePreviews,
      approvedReviews,
      adminConfigured: isAdminConfigured(),
    });
  });

  // Public plans catalog
  app.get('/api/plans', (_req: Request, res: Response) => {
    res.json({ plans: Object.values(PLAN_CATALOG) });
  });

  // First-run admin bootstrap status (boolean only)
  app.get('/api/admin/bootstrap-status', (_req: Request, res: Response) => {
    res.json({
      configured: isAdminConfigured(),
      viaEnv: Boolean(process.env.ADMIN_PASSWORD),
    });
  });

  // One-time first-run creator admin claim (locks immediately once claimed or env configured)
  app.post('/api/admin/claim', (req: Request, res: Response) => {
    const clientIp = req.ip || 'unknown';
    if (!checkRateLimit(`admin_claim:${clientIp}`, 10)) {
      res.status(429).json({ error: 'Too many attempts. Please wait a minute.' });
      return;
    }
    if (isAdminConfigured()) {
      res.status(409).json({ error: 'Admin credentials are already configured.' });
      return;
    }

    const body = req.body as { username?: unknown; password?: unknown };
    const username = typeof body.username === 'string' ? body.username.trim().toLowerCase() : '';
    const password = typeof body.password === 'string' ? body.password : '';

    if (username.length < 3 || username.length > 100) {
      res.status(400).json({ error: 'Admin username must be 3 to 100 characters.' });
      return;
    }
    if (password.length < 6 || password.length > 128) {
      res.status(400).json({ error: 'Admin password must be 6 to 128 characters.' });
      return;
    }

    const { salt, hash } = hashPasswordScrypt(password);
    writeStoredAdminAuth({
      username,
      passwordSalt: salt,
      passwordHash: hash,
      updatedAt: new Date().toISOString(),
    });

    res.json({ ok: true, username });
  });

  // Register a new 18+ member account using Username and/or Mobile Number + Password
  app.post('/api/auth/register', (req: Request, res: Response) => {
    const clientIp = req.ip || 'unknown';
    if (!checkRateLimit(`register:${clientIp}`, 40)) {
      res.status(429).json({ error: 'Too many registration attempts. Please wait a minute.' });
      return;
    }

    const store = readAppStore();
    if (!store.siteSettings.allowNewRegistrations) {
      res.status(403).json({ error: 'New registrations are temporarily paused.' });
      return;
    }

    const body = req.body as {
      displayName?: unknown;
      username?: unknown;
      phone?: unknown;
      dateOfBirth?: unknown;
      password?: unknown;
      confirmed18?: unknown;
    };

    const displayName = typeof body.displayName === 'string' ? body.displayName.trim() : '';
    const usernameRaw =
      typeof body.username === 'string'
        ? body.username.trim().replace(/^@+/, '').replace(/\s+/g, '_').toLowerCase()
        : '';
    const phoneRaw = typeof body.phone === 'string' ? body.phone.trim() : '';
    const dateOfBirth = typeof body.dateOfBirth === 'string' ? body.dateOfBirth.trim() : '';
    const password = typeof body.password === 'string' ? body.password : '';
    const confirmed18 = Boolean(body.confirmed18);

    if (displayName.length < 2 || displayName.length > 80) {
      res.status(400).json({ error: 'Please enter your name or display name (2 to 80 characters).' });
      return;
    }

    const phoneKey = normalizePhoneKey(phoneRaw);
    if (!usernameRaw && phoneKey.length === 0) {
      res.status(400).json({ error: 'Please enter a username or a mobile number.' });
      return;
    }
    if (usernameRaw && !/^[a-z0-9._-]{2,32}$/.test(usernameRaw)) {
      res.status(400).json({ error: 'Username must be 2-32 characters (letters, numbers, dot, dash, underscore).' });
      return;
    }
    if (phoneKey.length > 0 && (phoneKey.length < 10 || phoneKey.length > 15)) {
      res.status(400).json({ error: 'Please enter a valid 10 to 15 digit mobile number.' });
      return;
    }

    if (!confirmed18 || !isAtLeast18(dateOfBirth)) {
      res.status(400).json({ error: 'You must be at least 18 years old and accept the 18+ consent terms.' });
      return;
    }

    if (password.length < 6 || password.length > 128) {
      res.status(400).json({ error: 'Password must be 6 to 128 characters.' });
      return;
    }

    if (phoneKey) {
      const existingPhoneUser = Object.values(store.users).find((u) => u.phoneKey === phoneKey);
      if (existingPhoneUser) {
        res.status(409).json({ error: 'An account with this mobile number already exists. Please sign in.' });
        return;
      }
    }

    if (usernameRaw) {
      const existingUsernameUser = Object.values(store.users).find(
        (u) => (u.username || '').toLowerCase() === usernameRaw
      );
      if (existingUsernameUser) {
        res.status(409).json({ error: 'This username is already taken. Choose another one.' });
        return;
      }
    }

    // Block colliding with configured Super Admin username
    const adminStored = readStoredAdminAuth();
    const envAdminUser = (process.env.ADMIN_USERNAME || BOOTSTRAP_ADMIN_EMAIL).trim().toLowerCase();
    if (
      (usernameRaw && (usernameRaw === envAdminUser || usernameRaw === BOOTSTRAP_ADMIN_EMAIL)) ||
      (adminStored &&
        ((usernameRaw && adminStored.username.toLowerCase() === usernameRaw) ||
          (phoneKey && normalizePhoneKey(adminStored.username) === phoneKey)))
    ) {
      res.status(409).json({ error: 'This username is not available. Please choose another.' });
      return;
    }

    const uid = `usr_${Date.now()}_${crypto.randomBytes(4).toString('hex')}`;
    const { salt, hash } = hashPasswordScrypt(password);
    const now = Date.now();

    const record: StoredUserRecord = {
      uid,
      displayName: displayName.slice(0, 80),
      username: usernameRaw.slice(0, 32),
      phone: phoneRaw.slice(0, 30),
      phoneKey,
      email: '',
      avatarUrl: '',
      ageConfirmed18Plus: true,
      dateOfBirth: dateOfBirth.slice(0, 20),
      bio: '',
      subscriptionPlan: 'none',
      subscriptionStatus: 'inactive',
      subscriptionStartAtMs: null,
      subscriptionExpiresAtMs: null,
      isBlocked: false,
      emailVerified: true,
      phoneVerified: Boolean(phoneKey),
      browserPushEnabled: false,
      privacyHideLastSeen: false,
      passwordSalt: salt,
      passwordHash: hash,
      createdAtMs: now,
      updatedAtMs: now,
    };

    store.users[uid] = record;
    appendNotification(store, {
      recipientId: 'admin',
      type: 'registration',
      title: 'New User Registered',
      body: `${record.displayName}${record.username ? ` (@${record.username})` : ''}${record.phone ? ` · ${record.phone}` : ''} joined ${store.siteSettings.siteName}.`,
      link: 'admin',
    });
    writeAppStore(store);

    res.json({
      ok: true,
      uid,
      username: record.username,
      phone: record.phone,
      displayName: record.displayName,
    });
  });

  // Unified Login: verifies Super Admin credentials OR Member Username / Mobile Number / Name + Password
  app.post('/api/auth/login', (req: Request, res: Response) => {
    const clientIp = req.ip || 'unknown';
    if (!checkRateLimit(`login:${clientIp}`, 40)) {
      res.status(429).json({ error: 'Too many login attempts. Please wait a minute.' });
      return;
    }

    const body = req.body as { identifier?: unknown; password?: unknown };
    const rawIdentifier = typeof body.identifier === 'string' ? body.identifier.trim() : '';
    const password = typeof body.password === 'string' ? body.password : '';

    if (!rawIdentifier || !password) {
      res.status(400).json({ error: 'Please enter your username/mobile number and password.' });
      return;
    }

    const store = readAppStore();

    // 1. Check Super Admin credentials on the unified login endpoint
    const adminCheck = verifyAdminPasswordMatch(rawIdentifier, password);
    if (adminCheck.matched) {
      const creatorName = store.creatorProfiles.main?.name || 'Super Admin';
      const token = createSignedSessionToken({
        uid: 'admin_creator',
        role: 'admin',
        displayName: creatorName,
        phone: '',
      });
      res.json({
        ok: true,
        role: 'admin',
        token,
        user: {
          uid: 'admin_creator',
          displayName: creatorName,
          username: adminCheck.username,
          phone: '',
          email: '',
          avatarUrl: store.creatorProfiles.main?.avatarUrl || '',
          ageConfirmed18Plus: true,
          dateOfBirth: '1995-01-01',
          bio: '',
          subscriptionPlan: 'premium',
          subscriptionStatus: 'active',
          subscriptionStartAtMs: Date.now(),
          subscriptionExpiresAtMs: Date.now() + 3650 * 86400_000,
          isBlocked: false,
          emailVerified: true,
          phoneVerified: true,
          browserPushEnabled: false,
          privacyHideLastSeen: false,
          createdAtMs: Date.now(),
          updatedAtMs: Date.now(),
        },
      });
      return;
    }

    // 2. Match user by username (@username), mobile number (exact or last 10 digits), or unique displayName fallback
    const cleanId = rawIdentifier.replace(/^@+/, '').toLowerCase();
    const compactUnderscore = cleanId.replace(/\s+/g, '_');
    const compactNoSpace = cleanId.replace(/\s+/g, '');
    const phoneKey = normalizePhoneKey(rawIdentifier);
    const phoneLast10 = phoneKey.length >= 10 ? phoneKey.slice(-10) : '';

    let userRecord: StoredUserRecord | undefined = Object.values(store.users).find((u) => {
      const uname = (u.username || '').toLowerCase();
      return (
        uname.length >= 2 &&
        (uname === cleanId || uname === compactUnderscore || uname === compactNoSpace)
      );
    });

    if (!userRecord && phoneKey.length >= 10) {
      userRecord =
        Object.values(store.users).find((u) => u.phoneKey === phoneKey) ||
        Object.values(store.users).find(
          (u) => u.phoneKey && u.phoneKey.length >= 10 && u.phoneKey.slice(-10) === phoneLast10
        );
    }
    if (!userRecord) {
      const lowered = rawIdentifier.toLowerCase();
      const matchesByName = Object.values(store.users).filter(
        (u) => u.displayName.trim().toLowerCase() === lowered
      );
      if (matchesByName.length === 1) {
        userRecord = matchesByName[0];
      }
    }

    if (!userRecord) {
      res.status(401).json({ error: 'Invalid username/mobile number or password.' });
      return;
    }

    const candidateHash = hashPasswordScrypt(password, userRecord.passwordSalt).hash;
    if (!timingSafeCompareHex(candidateHash, userRecord.passwordHash)) {
      res.status(401).json({ error: 'Invalid username/mobile number or password.' });
      return;
    }

    if (userRecord.isBlocked) {
      res.status(403).json({ error: 'This account has been suspended for policy violations.' });
      return;
    }

    const token = createSignedSessionToken({
      uid: userRecord.uid,
      role: 'user',
      displayName: userRecord.displayName,
      phone: userRecord.phone,
    });

    res.json({
      ok: true,
      role: 'user',
      token,
      user: sanitizeUser(userRecord),
      entitlements: computeServerEntitlements(userRecord),
    });
  });

  // Password reset without Email: verify registered Username or Mobile Number + Date of Birth
  app.post('/api/auth/reset-password', (req: Request, res: Response) => {
    const clientIp = req.ip || 'unknown';
    if (!checkRateLimit(`reset_pw:${clientIp}`, 8)) {
      res.status(429).json({ error: 'Too many reset attempts. Please wait a minute.' });
      return;
    }

    const body = req.body as { phone?: unknown; dateOfBirth?: unknown; newPassword?: unknown };
    const idRaw = typeof body.phone === 'string' ? body.phone.trim() : '';
    const dateOfBirth = typeof body.dateOfBirth === 'string' ? body.dateOfBirth.trim() : '';
    const newPassword = typeof body.newPassword === 'string' ? body.newPassword : '';

    const cleanId = idRaw.replace(/^@+/, '').toLowerCase();
    const compactUnderscore = cleanId.replace(/\s+/g, '_');
    const phoneKey = normalizePhoneKey(idRaw);
    const phoneLast10 = phoneKey.length >= 10 ? phoneKey.slice(-10) : '';
    if ((!cleanId && phoneKey.length < 10) || !dateOfBirth) {
      res.status(400).json({ error: 'Enter your registered username or mobile number and date of birth.' });
      return;
    }
    if (newPassword.length < 6 || newPassword.length > 128) {
      res.status(400).json({ error: 'New password must be 6 to 128 characters.' });
      return;
    }

    const store = readAppStore();
    const userRecord = Object.values(store.users).find((u) => {
      const uname = (u.username || '').toLowerCase();
      const phoneMatch =
        phoneKey.length >= 10 &&
        (u.phoneKey === phoneKey || (u.phoneKey && u.phoneKey.length >= 10 && u.phoneKey.slice(-10) === phoneLast10));
      return (uname && (uname === cleanId || uname === compactUnderscore)) || phoneMatch;
    });
    if (!userRecord || userRecord.dateOfBirth !== dateOfBirth) {
      res.status(400).json({ error: 'Username/mobile number and date of birth do not match an existing account.' });
      return;
    }

    const { salt, hash } = hashPasswordScrypt(newPassword);
    userRecord.passwordSalt = salt;
    userRecord.passwordHash = hash;
    userRecord.updatedAtMs = Date.now();
    writeAppStore(store);

    res.json({ ok: true });
  });

  // Change password for logged-in user
  app.post('/api/auth/change-password', async (req: Request, res: Response) => {
    const caller = await verifyBearerCaller(req.headers.authorization);
    if (!caller || caller.role !== 'user') {
      res.status(401).json({ error: 'Member sign-in required.' });
      return;
    }

    const body = req.body as { newPassword?: unknown };
    const newPassword = typeof body.newPassword === 'string' ? body.newPassword : '';
    if (newPassword.length < 6 || newPassword.length > 128) {
      res.status(400).json({ error: 'Password must be 6 to 128 characters.' });
      return;
    }

    const store = readAppStore();
    const record = store.users[caller.uid];
    if (!record) {
      res.status(404).json({ error: 'Account not found.' });
      return;
    }

    const { salt, hash } = hashPasswordScrypt(newPassword);
    record.passwordSalt = salt;
    record.passwordHash = hash;
    record.updatedAtMs = Date.now();
    writeAppStore(store);

    res.json({ ok: true });
  });

  // Authenticated session snapshot (profile + live entitlements + notifications)
  app.get('/api/auth/me', async (req: Request, res: Response) => {
    const caller = await verifyBearerCaller(req.headers.authorization);
    if (!caller) {
      res.status(401).json({ error: 'Authentication required.' });
      return;
    }

    const store = readAppStore();
    const recipientId = caller.role === 'admin' ? 'admin' : caller.uid;
    const notifications = store.notifications
      .filter((n) => n.recipientId === recipientId)
      .slice(0, 40);

    if (caller.role === 'admin') {
      res.json({
        role: 'admin',
        user: {
          uid: 'admin_creator',
          displayName: store.creatorProfiles.main?.name || 'Creator Admin',
          phone: '',
          email: '',
          avatarUrl: store.creatorProfiles.main?.avatarUrl || '',
          ageConfirmed18Plus: true,
          dateOfBirth: '1995-01-01',
          bio: '',
          subscriptionPlan: 'premium',
          subscriptionStatus: 'active',
          subscriptionStartAtMs: Date.now(),
          subscriptionExpiresAtMs: Date.now() + 3650 * 86400_000,
          isBlocked: false,
          emailVerified: true,
          phoneVerified: true,
          browserPushEnabled: false,
          privacyHideLastSeen: false,
          createdAtMs: Date.now(),
          updatedAtMs: Date.now(),
        },
        entitlements: {
          active: true,
          isExpired: false,
          plan: 'premium',
          chatUnlocked: true,
          voiceCallsUnlocked: true,
          videoCallsUnlocked: true,
          expiresAtMs: Date.now() + 3650 * 86400_000,
        },
        notifications,
      });
      return;
    }

    const record = store.users[caller.uid] || null;
    if (!record) {
      res.status(401).json({ error: 'Account not found.' });
      return;
    }

    res.json({
      role: 'user',
      user: sanitizeUser(record),
      entitlements: computeServerEntitlements(record),
      notifications,
    });
  });

  // Update member profile settings
  app.patch('/api/user/profile', async (req: Request, res: Response) => {
    const caller = await verifyBearerCaller(req.headers.authorization);
    if (!caller || caller.role !== 'user') {
      res.status(401).json({ error: 'Authentication required.' });
      return;
    }

    const store = readAppStore();
    const record = store.users[caller.uid];
    if (!record) {
      res.status(404).json({ error: 'User profile not found.' });
      return;
    }

    const body = req.body as {
      displayName?: unknown;
      phone?: unknown;
      avatarUrl?: unknown;
      bio?: unknown;
      browserPushEnabled?: unknown;
      privacyHideLastSeen?: unknown;
    };

    if (typeof body.displayName === 'string' && body.displayName.trim().length > 0) {
      record.displayName = body.displayName.trim().slice(0, 80);
    }
    if (typeof body.phone === 'string' && body.phone.trim().length > 0) {
      const nextPhoneKey = normalizePhoneKey(body.phone);
      if (nextPhoneKey.length < 10 || nextPhoneKey.length > 15) {
        res.status(400).json({ error: 'Phone number must be 10 to 15 digits.' });
        return;
      }
      const conflict = Object.values(store.users).find(
        (u) => u.uid !== caller.uid && u.phoneKey === nextPhoneKey
      );
      if (conflict) {
        res.status(409).json({ error: 'This phone number is already linked to another account.' });
        return;
      }
      record.phone = body.phone.trim().slice(0, 30);
      record.phoneKey = nextPhoneKey;
    }
    if (typeof body.avatarUrl === 'string') {
      record.avatarUrl = body.avatarUrl.trim().slice(0, 2048);
    }
    if (typeof body.bio === 'string') {
      record.bio = body.bio.trim().slice(0, 300);
    }
    if (typeof body.browserPushEnabled === 'boolean') {
      record.browserPushEnabled = body.browserPushEnabled;
    }
    if (typeof body.privacyHideLastSeen === 'boolean') {
      record.privacyHideLastSeen = body.privacyHideLastSeen;
    }
    record.updatedAtMs = Date.now();
    writeAppStore(store);

    res.json({ ok: true, user: sanitizeUser(record) });
  });

  // Delete own user account
  app.delete('/api/user/account', async (req: Request, res: Response) => {
    const caller = await verifyBearerCaller(req.headers.authorization);
    if (!caller || caller.role !== 'user') {
      res.status(401).json({ error: 'Authentication required.' });
      return;
    }
    const store = readAppStore();
    delete store.users[caller.uid];
    delete store.conversations[caller.uid];
    delete store.messages[caller.uid];
    writeAppStore(store);
    res.json({ ok: true });
  });

  // Authoritative server-side subscription entitlement check
  app.get('/api/entitlements', async (req: Request, res: Response) => {
    const caller = await verifyBearerCaller(req.headers.authorization);
    if (!caller) {
      res.status(401).json({ error: 'Authentication required.' });
      return;
    }
    if (caller.role === 'admin') {
      res.json({
        active: true,
        isExpired: false,
        plan: 'premium',
        chatUnlocked: true,
        voiceCallsUnlocked: true,
        videoCallsUnlocked: true,
        expiresAtMs: Date.now() + 3650 * 86400_000,
      });
      return;
    }
    const store = readAppStore();
    res.json(computeServerEntitlements(store.users[caller.uid] || null));
  });

  // Member's payment submissions
  app.get('/api/payments/my', async (req: Request, res: Response) => {
    const caller = await verifyBearerCaller(req.headers.authorization);
    if (!caller) {
      res.status(401).json({ error: 'Authentication required.' });
      return;
    }
    const store = readAppStore();
    const list = Object.values(store.payments)
      .filter((p) => p.userId === caller.uid)
      .sort((a, b) => b.createdAtMs - a.createdAtMs);
    res.json({ payments: list });
  });

  // Submit Manual UPI Payment (strict price, screenshot, and UTR deduplication on backend)
  app.post('/api/payments/submit', async (req: Request, res: Response) => {
    const clientIp = req.ip || 'unknown';
    if (!checkRateLimit(`pay_submit:${clientIp}`, 20)) {
      res.status(429).json({ error: 'Too many payment requests. Please wait a minute.' });
      return;
    }

    const caller = await verifyBearerCaller(req.headers.authorization);
    if (!caller || caller.role !== 'user') {
      res.status(401).json({ error: 'Please sign in before submitting payment.' });
      return;
    }

    const store = readAppStore();
    const userRecord = store.users[caller.uid];
    if (!userRecord || userRecord.isBlocked) {
      res.status(403).json({ error: 'Account unavailable for payment submission.' });
      return;
    }

    const body = req.body as {
      plan?: unknown;
      amount?: unknown;
      utrNumber?: unknown;
      screenshotUrl?: unknown;
    };

    if (!isPlanId(body.plan)) {
      res.status(400).json({ error: 'Invalid subscription plan selected.' });
      return;
    }
    const spec = PLAN_CATALOG[body.plan];
    const submittedAmount = Number(body.amount);
    if (!Number.isFinite(submittedAmount) || submittedAmount !== spec.price) {
      res.status(400).json({
        error: `Payment amount mismatch for ${spec.name}. Required amount is ₹${spec.price}.`,
      });
      return;
    }

    const rawUtr =
      typeof body.utrNumber === 'string'
        ? body.utrNumber.trim().toUpperCase().replace(/[^A-Z0-9_-]/g, '')
        : '';
    if (rawUtr.length < 6 || rawUtr.length > 40) {
      res.status(400).json({ error: 'Enter a valid UTR number (6 to 40 alphanumeric characters).' });
      return;
    }

    const screenshotUrl = typeof body.screenshotUrl === 'string' ? body.screenshotUrl.trim() : '';
    if (!screenshotUrl.startsWith('/api/media/payment/')) {
      res.status(400).json({ error: 'Valid uploaded payment screenshot is required.' });
      return;
    }
    const filename = screenshotUrl.slice('/api/media/payment/'.length);
    if (!/^[a-zA-Z0-9_-]+\.[a-z0-9]+$/.test(filename)) {
      res.status(400).json({ error: 'Invalid payment screenshot reference.' });
      return;
    }
    const paymentMediaDir = path.resolve(UPLOADS_ROOT, 'payment');
    const resolvedFile = path.resolve(paymentMediaDir, filename);
    if (!resolvedFile.startsWith(paymentMediaDir + path.sep) || !fs.existsSync(resolvedFile)) {
      res.status(400).json({ error: 'Payment screenshot file not found on server.' });
      return;
    }

    const duplicateInStore = Object.values(store.payments).find(
      (p) => p.utrNumber === rawUtr && p.status !== 'rejected'
    );
    const ledger = readPaymentLedger();
    const duplicateInLedger = ledger[rawUtr] && ledger[rawUtr].status !== 'rejected';
    if (duplicateInStore || duplicateInLedger) {
      res.status(409).json({
        error: 'Duplicate UTR detected: this transaction reference has already been used.',
      });
      return;
    }

    const now = Date.now();
    const paymentId = `pay_${now}_${crypto.randomBytes(3).toString('hex')}`;
    const payment: StoredPaymentRequest = {
      paymentId,
      userId: userRecord.uid,
      userName: userRecord.displayName,
      userEmail: userRecord.phone,
      userPhone: userRecord.phone,
      plan: spec.id,
      amount: spec.price,
      utrNumber: rawUtr,
      screenshotUrl,
      status: 'pending',
      adminNote: '',
      reviewedBy: '',
      createdAtMs: now,
      updatedAtMs: now,
    };

    store.payments[paymentId] = payment;
    if (userRecord.subscriptionStatus === 'inactive') {
      userRecord.subscriptionStatus = 'pending';
      userRecord.updatedAtMs = now;
    }

    ledger[rawUtr] = {
      paymentId,
      userId: userRecord.uid,
      plan: spec.id,
      amount: spec.price,
      utrNumber: rawUtr,
      status: 'pending',
      updatedAt: new Date(now).toISOString(),
    };
    writePaymentLedger(ledger);

    appendNotification(store, {
      recipientId: 'admin',
      type: 'payment',
      title: 'New UPI Payment Verification',
      body: `${userRecord.displayName} (${userRecord.phone}) submitted ₹${spec.price} (${spec.name}) · UTR ${rawUtr}`,
      link: 'admin',
    });
    writeAppStore(store);

    res.json({ ok: true, payment });
  });

  // Keep /api/payments/verify-submission for compatibility
  app.post('/api/payments/verify-submission', async (req: Request, res: Response) => {
    const caller = await verifyBearerCaller(req.headers.authorization);
    if (!caller) {
      res.status(401).json({ error: 'Please sign in before submitting payment.' });
      return;
    }
    const body = req.body as {
      plan?: unknown;
      amount?: unknown;
      utrNumber?: unknown;
      screenshotUrl?: unknown;
    };
    if (!isPlanId(body.plan)) {
      res.status(400).json({ error: 'Invalid subscription plan selected.' });
      return;
    }
    const spec = PLAN_CATALOG[body.plan];
    if (Number(body.amount) !== spec.price) {
      res.status(400).json({ error: `Payment amount mismatch for ${spec.name}. Required ₹${spec.price}.` });
      return;
    }
    const rawUtr =
      typeof body.utrNumber === 'string'
        ? body.utrNumber.trim().toUpperCase().replace(/[^A-Z0-9_-]/g, '')
        : '';
    if (rawUtr.length < 6 || rawUtr.length > 40) {
      res.status(400).json({ error: 'Enter a valid UTR number (6 to 40 alphanumeric characters).' });
      return;
    }
    const ledger = readPaymentLedger();
    if (ledger[rawUtr] && ledger[rawUtr].status !== 'rejected') {
      res.status(409).json({ error: 'Duplicate UTR detected.' });
      return;
    }
    res.json({
      ok: true,
      plan: spec.id,
      amount: spec.price,
      durationDays: spec.durationDays,
      utrNumber: rawUtr,
    });
  });

  // Member Private Chat endpoints (strictly gated on active subscription)
  app.get('/api/conversations/my', async (req: Request, res: Response) => {
    const caller = await verifyBearerCaller(req.headers.authorization);
    if (!caller || caller.role !== 'user') {
      res.status(401).json({ error: 'Sign in required.' });
      return;
    }
    const store = readAppStore();
    const userRecord = store.users[caller.uid] || null;
    const ent = computeServerEntitlements(userRecord);
    if (!ent.chatUnlocked) {
      res.status(403).json({ error: 'Active subscription required for Private Chat.' });
      return;
    }

    const now = Date.now();
    if (!store.conversations[caller.uid] && userRecord) {
      store.conversations[caller.uid] = {
        userId: caller.uid,
        userName: userRecord.displayName,
        userUsername: userRecord.username || '',
        userPhone: userRecord.phone || '',
        userAvatar: userRecord.avatarUrl || '',
        lastMessage: 'Private conversation started',
        lastMessageType: 'system',
        lastMessageAtMs: now,
        unreadForCreator: 0,
        unreadForUser: 0,
        userTyping: false,
        creatorTyping: false,
        userLastSeenMs: now,
        isBlocked: false,
        updatedAtMs: now,
      };
      writeAppStore(store);
    }

    const conv = store.conversations[caller.uid] || null;
    const msgs = store.messages[caller.uid] || [];
    res.json({ conversation: conv, messages: msgs.slice(-150) });
  });

  app.post('/api/conversations/my/messages', async (req: Request, res: Response) => {
    const caller = await verifyBearerCaller(req.headers.authorization);
    if (!caller || caller.role !== 'user') {
      res.status(401).json({ error: 'Sign in required.' });
      return;
    }
    const store = readAppStore();
    const userRecord = store.users[caller.uid] || null;
    const ent = computeServerEntitlements(userRecord);
    if (!ent.chatUnlocked || !userRecord) {
      res.status(403).json({ error: 'Active subscription required to send private messages.' });
      return;
    }

    const conv = store.conversations[caller.uid];
    if (conv?.isBlocked) {
      res.status(403).json({ error: 'This conversation is blocked.' });
      return;
    }

    const body = req.body as {
      type?: unknown;
      text?: unknown;
      mediaUrl?: unknown;
      voiceDuration?: unknown;
    };
    const msgType =
      body.type === 'image' || body.type === 'voice' || body.type === 'video' ? body.type : 'text';
    const text = typeof body.text === 'string' ? body.text.trim().slice(0, 2000) : '';
    const mediaUrl = typeof body.mediaUrl === 'string' ? body.mediaUrl.trim().slice(0, 2048) : '';
    const voiceDuration = Math.min(600, Math.max(0, Number(body.voiceDuration) || 0));

    if (msgType === 'text' && !text) {
      res.status(400).json({ error: 'Message text is required.' });
      return;
    }
    if ((msgType === 'image' || msgType === 'voice' || msgType === 'video') && !mediaUrl) {
      res.status(400).json({ error: 'Media URL is required.' });
      return;
    }

    const now = Date.now();
    const summary =
      msgType === 'image'
        ? 'Sent a photo'
        : msgType === 'video'
        ? 'Sent a video'
        : msgType === 'voice'
        ? `Voice message (${voiceDuration}s)`
        : text.slice(0, 120);

    const existingConv = conv || {
      userId: caller.uid,
      userName: userRecord.displayName,
      userUsername: userRecord.username || '',
      userPhone: userRecord.phone || '',
      userAvatar: userRecord.avatarUrl || '',
      lastMessage: summary,
      lastMessageType: msgType,
      lastMessageAtMs: now,
      unreadForCreator: 0,
      unreadForUser: 0,
      userTyping: false,
      creatorTyping: false,
      userLastSeenMs: now,
      isBlocked: false,
      updatedAtMs: now,
    };

    existingConv.userName = userRecord.displayName;
    existingConv.userUsername = userRecord.username || '';
    existingConv.userPhone = userRecord.phone || '';
    existingConv.userAvatar = userRecord.avatarUrl || '';
    existingConv.lastMessage = summary;
    existingConv.lastMessageType = msgType;
    existingConv.lastMessageAtMs = now;
    existingConv.unreadForCreator = (existingConv.unreadForCreator || 0) + 1;
    existingConv.userTyping = false;
    existingConv.userLastSeenMs = now;
    existingConv.updatedAtMs = now;
    store.conversations[caller.uid] = existingConv;

    const msg: StoredChatMessage = {
      id: `msg_${now}_${crypto.randomBytes(3).toString('hex')}`,
      senderId: caller.uid,
      senderRole: 'user',
      type: msgType,
      text,
      mediaUrl,
      voiceDuration,
      isRead: false,
      deletedBySender: false,
      createdAtMs: now,
    };
    if (!store.messages[caller.uid]) store.messages[caller.uid] = [];
    store.messages[caller.uid].push(msg);

    appendNotification(store, {
      recipientId: 'admin',
      type: 'message',
      title: `Message from ${userRecord.displayName}${userRecord.username ? ` (@${userRecord.username})` : ''}`,
      body: summary,
      link: 'admin',
    });
    writeAppStore(store);

    res.json({ ok: true, message: msg, conversation: existingConv });
  });

  app.patch('/api/conversations/my/state', async (req: Request, res: Response) => {
    const caller = await verifyBearerCaller(req.headers.authorization);
    if (!caller || caller.role !== 'user') {
      res.status(401).json({ error: 'Sign in required.' });
      return;
    }
    const store = readAppStore();
    const conv = store.conversations[caller.uid];
    if (!conv) {
      res.json({ ok: true });
      return;
    }
    const body = req.body as { typing?: unknown; markRead?: unknown };
    let changed = false;
    if (typeof body.typing === 'boolean' && conv.userTyping !== body.typing) {
      conv.userTyping = body.typing;
      conv.updatedAtMs = Date.now();
      changed = true;
    }
    if (body.markRead === true) {
      const msgs = store.messages[caller.uid] || [];
      msgs.forEach((m) => {
        if (m.senderRole === 'creator' && !m.isRead) {
          m.isRead = true;
          changed = true;
        }
      });
      if (conv.unreadForUser !== 0) {
        conv.unreadForUser = 0;
        changed = true;
      }
    }
    if (changed) writeAppStore(store);
    res.json({ ok: true });
  });

  app.delete('/api/conversations/my/messages/:msgId', async (req: Request, res: Response) => {
    const caller = await verifyBearerCaller(req.headers.authorization);
    if (!caller || caller.role !== 'user') {
      res.status(401).json({ error: 'Sign in required.' });
      return;
    }
    const msgId = String(req.params.msgId || '');
    const store = readAppStore();
    const msgs = store.messages[caller.uid] || [];
    const target = msgs.find((m) => m.id === msgId && m.senderId === caller.uid);
    if (target) {
      target.deletedBySender = true;
      target.text = 'Message deleted';
      target.mediaUrl = '';
      writeAppStore(store);
    }
    res.json({ ok: true });
  });

  // Exclusive vault protected payload (gated on active subscriber or admin)
  app.get('/api/exclusive/unlocked', async (req: Request, res: Response) => {
    const caller = await verifyBearerCaller(req.headers.authorization);
    if (!caller) {
      res.status(401).json({ error: 'Sign in required.' });
      return;
    }
    const store = readAppStore();
    if (caller.role !== 'admin') {
      const ent = computeServerEntitlements(store.users[caller.uid] || null);
      if (!ent.active) {
        res.status(403).json({ error: 'Active subscription required.' });
        return;
      }
    }
    const protectedMap: Record<string, { mediaUrl: string; fullText: string; durationLabel: string }> = {};
    Object.values(store.exclusiveContent)
      .filter((item) => item.isVisible || caller.role === 'admin')
      .forEach((item) => {
        protectedMap[item.contentId] = {
          mediaUrl: item.mediaUrl,
          fullText: item.fullText,
          durationLabel: item.durationLabel,
        };
      });
    res.json({ protectedMap });
  });

  // Submit verified subscriber review
  app.post('/api/reviews', async (req: Request, res: Response) => {
    const caller = await verifyBearerCaller(req.headers.authorization);
    if (!caller || caller.role !== 'user') {
      res.status(401).json({ error: 'Sign in required.' });
      return;
    }
    const store = readAppStore();
    const userRecord = store.users[caller.uid] || null;
    const ent = computeServerEntitlements(userRecord);
    if (!ent.active || !userRecord) {
      res.status(403).json({ error: 'Only active verified subscribers can leave a review.' });
      return;
    }
    const body = req.body as { rating?: unknown; comment?: unknown };
    const rating = Math.min(5, Math.max(1, Math.round(Number(body.rating) || 5)));
    const comment = typeof body.comment === 'string' ? body.comment.trim().slice(0, 1000) : '';
    if (comment.length < 5) {
      res.status(400).json({ error: 'Please write at least 5 characters.' });
      return;
    }

    const now = Date.now();
    store.reviews[caller.uid] = {
      reviewId: caller.uid,
      userId: caller.uid,
      userName: userRecord.displayName,
      rating,
      comment,
      verifiedSubscriber: true,
      approved: false,
      adminReply: '',
      createdAtMs: store.reviews[caller.uid]?.createdAtMs || now,
      updatedAtMs: now,
    };
    writeAppStore(store);
    res.json({ ok: true });
  });

  // Notifications read/mark-read
  app.post('/api/notifications/read', async (req: Request, res: Response) => {
    const caller = await verifyBearerCaller(req.headers.authorization);
    if (!caller) {
      res.status(401).json({ error: 'Sign in required.' });
      return;
    }
    const recipientId = caller.role === 'admin' ? 'admin' : caller.uid;
    const body = req.body as { notificationId?: unknown; all?: unknown };
    const store = readAppStore();
    store.notifications.forEach((n) => {
      if (n.recipientId === recipientId) {
        if (body.all === true || n.notificationId === body.notificationId) {
          n.isRead = true;
        }
      }
    });
    writeAppStore(store);
    res.json({ ok: true });
  });

  // Support / safety reports
  app.post('/api/reports', async (req: Request, res: Response) => {
    const clientIp = req.ip || 'unknown';
    if (!checkRateLimit(`reports:${clientIp}`, 15)) {
      res.status(429).json({ error: 'Too many requests. Please wait a minute.' });
      return;
    }

    const caller = await verifyBearerCaller(req.headers.authorization);
    const body = req.body as {
      category?: unknown;
      contact?: unknown;
      subject?: unknown;
      message?: unknown;
    };
    const allowedCats = new Set(['abuse', 'impersonation', 'payment_support', 'contact', 'bug']);
    const category =
      typeof body.category === 'string' && allowedCats.has(body.category)
        ? (body.category as StoredReport['category'])
        : 'contact';
    const subject = typeof body.subject === 'string' ? body.subject.trim().slice(0, 120) : '';
    const message = typeof body.message === 'string' ? body.message.trim().slice(0, 2000) : '';
    const contact = typeof body.contact === 'string' ? body.contact.trim().slice(0, 150) : '';

    if (!subject || message.length < 5) {
      res.status(400).json({ error: 'Subject and message (min 5 characters) are required.' });
      return;
    }

    const store = readAppStore();
    const reportId = `rep_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`;
    store.reports[reportId] = {
      reportId,
      reporterId: caller?.uid || 'visitor',
      reporterEmail: contact || caller?.phone || '',
      category,
      subject,
      message,
      status: 'open',
      createdAtMs: Date.now(),
    };
    appendNotification(store, {
      recipientId: 'admin',
      type: 'system',
      title: `New ${category.replace('_', ' ')} ticket`,
      body: `${caller?.displayName || contact || 'Visitor'}: ${subject}`,
      link: 'admin',
    });
    writeAppStore(store);
    res.json({ ok: true, reportId });
  });

  // WebRTC ICE server configuration (restricted to Admin or active ₹1,999 Premium All Access subscribers)
  app.get('/api/rtc-config', async (req: Request, res: Response) => {
    const caller = await verifyBearerCaller(req.headers.authorization);
    if (!caller) {
      res.status(401).json({ error: 'Authentication required for RTC configuration.' });
      return;
    }

    if (caller.role !== 'admin') {
      const store = readAppStore();
      const ent = computeServerEntitlements(store.users[caller.uid] || null);
      if (!ent.voiceCallsUnlocked && !ent.videoCallsUnlocked) {
        res.status(403).json({
          error: 'Voice and Video Calls are unlocked only with the ₹1,999 Premium All Access plan.',
        });
        return;
      }
    }

    const iceServers: Array<{ urls: string | string[]; username?: string; credential?: string }> = [
      {
        urls: [
          'stun:stun.l.google.com:19302',
          'stun:stun1.l.google.com:19302',
          'stun:stun2.l.google.com:19302',
        ],
      },
    ];

    if (process.env.TURN_URL) {
      iceServers.push({
        urls: process.env.TURN_URL,
        ...(process.env.TURN_USERNAME ? { username: process.env.TURN_USERNAME } : {}),
        ...(process.env.TURN_CREDENTIAL ? { credential: process.env.TURN_CREDENTIAL } : {}),
      });
    }

    res.json({ iceServers });
  });

  // WebRTC Call Signaling endpoints
  app.get('/api/calls/my', async (req: Request, res: Response) => {
    const caller = await verifyBearerCaller(req.headers.authorization);
    if (!caller) {
      res.status(401).json({ error: 'Authentication required.' });
      return;
    }
    const store = readAppStore();
    const list = Object.values(store.calls)
      .filter((c) => caller.role === 'admin' || c.callerId === caller.uid)
      .sort((a, b) => b.createdAtMs - a.createdAtMs)
      .slice(0, 30);
    res.json({ calls: list });
  });

  app.post('/api/calls', async (req: Request, res: Response) => {
    const caller = await verifyBearerCaller(req.headers.authorization);
    if (!caller || caller.role !== 'user') {
      res.status(401).json({ error: 'Sign in required.' });
      return;
    }
    const store = readAppStore();
    const userRecord = store.users[caller.uid] || null;
    const ent = computeServerEntitlements(userRecord);
    const body = req.body as { callId?: unknown; type?: unknown; offerSdp?: unknown };
    const callType = body.type === 'video' ? 'video' : 'voice';

    if ((callType === 'voice' && !ent.voiceCallsUnlocked) || (callType === 'video' && !ent.videoCallsUnlocked)) {
      res.status(403).json({ error: 'Voice and Video Calls require the ₹1,999 Premium All Access plan.' });
      return;
    }

    const cp = store.creatorProfiles.main || DEFAULT_CREATOR_PROFILE;
    if (cp.callAvailability !== 'available') {
      res.status(409).json({ error: `Creator is currently ${cp.callAvailability}.` });
      return;
    }
    if ((callType === 'voice' && !cp.voiceCallsEnabled) || (callType === 'video' && !cp.videoCallsEnabled)) {
      res.status(403).json({ error: `${callType} calls are currently paused by creator.` });
      return;
    }

    const now = Date.now();
    const callId =
      typeof body.callId === 'string' && /^[a-zA-Z0-9_-]{4,80}$/.test(body.callId)
        ? body.callId
        : `call_${now}_${crypto.randomBytes(3).toString('hex')}`;
    const offerSdp = typeof body.offerSdp === 'string' ? body.offerSdp.slice(0, 25000) : '';

    const session: StoredCallSession = {
      callId,
      callerId: caller.uid,
      callerName: userRecord?.displayName || 'Subscriber',
      callerAvatar: userRecord?.avatarUrl || '',
      calleeRole: 'creator',
      type: callType,
      status: 'ringing',
      offerSdp,
      answerSdp: '',
      durationSeconds: 0,
      createdAtMs: now,
      updatedAtMs: now,
    };

    store.calls[callId] = session;
    store.callCandidates[callId] = { offer: [], answer: [] };
    appendNotification(store, {
      recipientId: 'admin',
      type: 'call',
      title: `Incoming ${callType === 'video' ? 'Video' : 'Voice'} Call`,
      body: `${session.callerName} is calling you on TalkToMe ❤️`,
      link: 'admin',
    });
    writeAppStore(store);

    res.json({ ok: true, call: session });
  });

  app.get('/api/calls/:callId', async (req: Request, res: Response) => {
    const caller = await verifyBearerCaller(req.headers.authorization);
    if (!caller) {
      res.status(401).json({ error: 'Sign in required.' });
      return;
    }
    const callId = String(req.params.callId || '');
    const store = readAppStore();
    const session = store.calls[callId];
    if (!session || (caller.role !== 'admin' && session.callerId !== caller.uid)) {
      res.status(404).json({ error: 'Call session not found.' });
      return;
    }
    const cands = store.callCandidates[callId] || { offer: [], answer: [] };
    res.json({ call: session, offerCandidates: cands.offer, answerCandidates: cands.answer });
  });

  app.post('/api/calls/:callId/candidates', async (req: Request, res: Response) => {
    const caller = await verifyBearerCaller(req.headers.authorization);
    if (!caller) {
      res.status(401).json({ error: 'Sign in required.' });
      return;
    }
    const callId = String(req.params.callId || '');
    const store = readAppStore();
    const session = store.calls[callId];
    if (!session || (caller.role !== 'admin' && session.callerId !== caller.uid)) {
      res.status(404).json({ error: 'Call session not found.' });
      return;
    }
    const body = req.body as { candidate?: unknown; sdpMid?: unknown; sdpMLineIndex?: unknown };
    const candidate = typeof body.candidate === 'string' ? body.candidate.slice(0, 2000) : '';
    if (!candidate) {
      res.status(400).json({ error: 'Empty ICE candidate.' });
      return;
    }
    if (!store.callCandidates[callId]) {
      store.callCandidates[callId] = { offer: [], answer: [] };
    }
    const bucket = caller.role === 'admin' ? store.callCandidates[callId].answer : store.callCandidates[callId].offer;
    bucket.push({
      candidate,
      sdpMid: typeof body.sdpMid === 'string' ? body.sdpMid.slice(0, 64) : '',
      sdpMLineIndex: Number(body.sdpMLineIndex) || 0,
      createdAtMs: Date.now(),
    });
    writeAppStore(store);
    res.json({ ok: true });
  });

  app.patch('/api/calls/:callId', async (req: Request, res: Response) => {
    const caller = await verifyBearerCaller(req.headers.authorization);
    if (!caller) {
      res.status(401).json({ error: 'Sign in required.' });
      return;
    }
    const callId = String(req.params.callId || '');
    const store = readAppStore();
    const session = store.calls[callId];
    if (!session || (caller.role !== 'admin' && session.callerId !== caller.uid)) {
      res.status(404).json({ error: 'Call session not found.' });
      return;
    }
    const body = req.body as { status?: unknown; answerSdp?: unknown; durationSeconds?: unknown };
    const now = Date.now();
    if (caller.role === 'admin') {
      if (
        body.status === 'active' ||
        body.status === 'ended' ||
        body.status === 'rejected' ||
        body.status === 'missed'
      ) {
        session.status = body.status;
      }
      if (typeof body.answerSdp === 'string' && body.answerSdp) {
        session.answerSdp = body.answerSdp.slice(0, 25000);
      }
      if (typeof body.durationSeconds === 'number') {
        session.durationSeconds = Math.max(0, Math.round(body.durationSeconds));
      }
      if (body.status === 'rejected') {
        appendNotification(store, {
          recipientId: session.callerId,
          type: 'call',
          title: 'Missed Call',
          body: `${store.creatorProfiles.main?.name || 'Creator'} declined or missed your ${session.type} call.`,
          link: 'dashboard',
        });
      }
    } else {
      if (body.status === 'ended' || body.status === 'missed') {
        session.status = body.status;
      }
      if (typeof body.durationSeconds === 'number') {
        session.durationSeconds = Math.max(0, Math.round(body.durationSeconds));
      }
    }
    session.updatedAtMs = now;
    writeAppStore(store);
    res.json({ ok: true, call: session });
  });

  // --- ADMIN ROUTES (strictly protected by role === 'admin') ---

  app.get('/api/admin/status', async (req: Request, res: Response) => {
    const caller = await verifyBearerCaller(req.headers.authorization);
    if (!caller || caller.role !== 'admin') {
      res.status(403).json({ error: 'Forbidden' });
      return;
    }
    const envConfigured = Boolean(process.env.ADMIN_PASSWORD);
    const stored = readStoredAdminAuth();
    res.json({
      configured: envConfigured || Boolean(stored),
      viaEnv: envConfigured && !stored,
      username: stored?.username || (envConfigured ? process.env.ADMIN_USERNAME || BOOTSTRAP_ADMIN_EMAIL : ''),
    });
  });

  app.post('/api/admin/save-credentials', async (req: Request, res: Response) => {
    const caller = await verifyBearerCaller(req.headers.authorization);
    if (!caller || caller.role !== 'admin') {
      res.status(403).json({ error: 'Admin authorization required.' });
      return;
    }

    const body = req.body as { username?: unknown; password?: unknown };
    const username = typeof body.username === 'string' ? body.username.trim().toLowerCase() : '';
    const password = typeof body.password === 'string' ? body.password : '';

    if (username.length < 3 || username.length > 100) {
      res.status(400).json({ error: 'Admin username must be 3 to 100 characters.' });
      return;
    }
    if (password.length < 6 || password.length > 128) {
      res.status(400).json({ error: 'Admin password must be 6 to 128 characters.' });
      return;
    }

    const { salt, hash } = hashPasswordScrypt(password);
    writeStoredAdminAuth({
      username,
      passwordSalt: salt,
      passwordHash: hash,
      updatedAt: new Date().toISOString(),
    });

    res.json({ ok: true, username });
  });

  app.post('/api/admin/verify', (req: Request, res: Response) => {
    const clientIp = req.ip || 'unknown';
    if (!checkRateLimit(`admin_login:${clientIp}`, 12)) {
      res.status(429).json({ error: 'Too many login attempts. Please wait a minute.' });
      return;
    }
    const body = req.body as { identifier?: unknown; password?: unknown };
    const identifier = typeof body.identifier === 'string' ? body.identifier : '';
    const password = typeof body.password === 'string' ? body.password : '';
    const check = verifyAdminPasswordMatch(identifier, password);
    if (!check.matched) {
      res.json({ matched: false });
      return;
    }
    const token = createSignedSessionToken({
      uid: 'admin_creator',
      role: 'admin',
      displayName: 'Creator Admin',
      phone: '',
    });
    res.json({ matched: true, adminToken: token, username: check.username });
  });

  app.get('/api/admin/overview', async (req: Request, res: Response) => {
    const caller = await verifyBearerCaller(req.headers.authorization);
    if (!caller || caller.role !== 'admin') {
      res.status(403).json({ error: 'Admin authorization required.' });
      return;
    }

    const store = readAppStore();
    const users = Object.values(store.users)
      .map(sanitizeUser)
      .sort((a, b) => b.createdAtMs - a.createdAtMs);
    const payments = Object.values(store.payments).sort((a, b) => b.createdAtMs - a.createdAtMs);
    const conversations = Object.values(store.conversations)
      .map((c) => {
        const u = store.users[c.userId];
        return {
          ...c,
          userName: u?.displayName || c.userName,
          userUsername: u?.username || c.userUsername || '',
          userPhone: u?.phone || c.userPhone || '',
          userAvatar: u?.avatarUrl || c.userAvatar || '',
        };
      })
      .sort((a, b) => b.lastMessageAtMs - a.lastMessageAtMs);
    const calls = Object.values(store.calls).sort((a, b) => b.createdAtMs - a.createdAtMs);
    const reviews = Object.values(store.reviews).sort((a, b) => b.createdAtMs - a.createdAtMs);
    const exclusiveItems = Object.values(store.exclusiveContent).sort(
      (a, b) => b.createdAtMs - a.createdAtMs
    );
    const reports = Object.values(store.reports).sort((a, b) => b.createdAtMs - a.createdAtMs);
    const notifications = store.notifications.filter((n) => n.recipientId === 'admin').slice(0, 50);

    res.json({
      users,
      payments,
      conversations,
      calls,
      reviews,
      exclusiveItems,
      reports,
      notifications,
      creatorProfile: store.creatorProfiles.main || DEFAULT_CREATOR_PROFILE,
      siteSettings: store.siteSettings,
    });
  });

  // Admin approve payment (handles both /api/admin/payments/:id/approve and /api/payments/approve)
  const approvePaymentHandler = async (req: Request, res: Response) => {
    const caller = await verifyBearerCaller(req.headers.authorization);
    if (!caller || caller.role !== 'admin') {
      res.status(403).json({ error: 'Admin verification required to approve payments.' });
      return;
    }

    const body = req.body as {
      paymentId?: unknown;
      userId?: unknown;
      plan?: unknown;
      amount?: unknown;
      utrNumber?: unknown;
    };
    const paramId = typeof req.params.paymentId === 'string' ? req.params.paymentId : '';
    const paymentId = paramId || (typeof body.paymentId === 'string' ? body.paymentId.trim() : '');

    const store = readAppStore();
    const pay = store.payments[paymentId];

    const planRaw = pay ? pay.plan : body.plan;
    const amountRaw = pay ? pay.amount : Number(body.amount);
    const utrRaw = pay ? pay.utrNumber : typeof body.utrNumber === 'string' ? body.utrNumber.trim().toUpperCase() : '';
    const targetUserId = pay ? pay.userId : typeof body.userId === 'string' ? body.userId.trim() : '';

    if (!paymentId || !targetUserId || !isPlanId(planRaw) || !utrRaw) {
      res.status(400).json({ error: 'Invalid payment approval payload.' });
      return;
    }

    const spec = PLAN_CATALOG[planRaw];
    if (amountRaw !== spec.price) {
      res.status(400).json({
        error: `Cannot verify payment: submitted ₹${String(amountRaw)} does not match ${spec.name} price ₹${spec.price}.`,
      });
      return;
    }

    const nowMs = Date.now();
    const targetUser = store.users[targetUserId];
    const existingExp = targetUser?.subscriptionExpiresAtMs ?? 0;
    const baseMs = existingExp > nowMs ? existingExp : nowMs;
    const expiresAtMs = baseMs + spec.durationDays * 24 * 60 * 60 * 1000;

    if (pay) {
      pay.status = 'approved';
      pay.adminNote = `Verified on backend (${spec.name}) and activated.`;
      pay.reviewedBy = caller.uid;
      pay.updatedAtMs = nowMs;
    }

    if (targetUser) {
      targetUser.subscriptionPlan = spec.id;
      targetUser.subscriptionStatus = 'active';
      targetUser.subscriptionStartAtMs =
        existingExp > nowMs && targetUser.subscriptionStartAtMs ? targetUser.subscriptionStartAtMs : nowMs;
      targetUser.subscriptionExpiresAtMs = expiresAtMs;
      targetUser.updatedAtMs = nowMs;
    }

    const ledger = readPaymentLedger();
    ledger[utrRaw] = {
      paymentId,
      userId: targetUserId,
      plan: spec.id,
      amount: spec.price,
      utrNumber: utrRaw,
      status: 'approved',
      verifiedBy: caller.uid,
      updatedAt: new Date(nowMs).toISOString(),
    };
    writePaymentLedger(ledger);

    appendNotification(store, {
      recipientId: targetUserId,
      type: 'payment',
      title: 'Payment Approved ❤️',
      body: `Your ${spec.name} subscription is now active! Open Private Chat anytime.`,
      link: 'chat',
    });
    writeAppStore(store);

    res.json({
      ok: true,
      plan: spec.id,
      amount: spec.price,
      durationDays: spec.durationDays,
      startAtMs: nowMs,
      expiresAtMs,
    });
  };

  app.post('/api/admin/payments/:paymentId/approve', approvePaymentHandler);
  app.post('/api/payments/approve', approvePaymentHandler);

  const rejectPaymentHandler = async (req: Request, res: Response) => {
    const caller = await verifyBearerCaller(req.headers.authorization);
    if (!caller || caller.role !== 'admin') {
      res.status(403).json({ error: 'Admin verification required.' });
      return;
    }
    const body = req.body as { paymentId?: unknown; reason?: unknown };
    const paramId = typeof req.params.paymentId === 'string' ? req.params.paymentId : '';
    const paymentId = paramId || (typeof body.paymentId === 'string' ? body.paymentId.trim() : '');
    const reason =
      typeof body.reason === 'string' && body.reason.trim()
        ? body.reason.trim().slice(0, 300)
        : 'UTR could not be matched with bank statement.';

    const store = readAppStore();
    const pay = store.payments[paymentId];
    if (pay) {
      pay.status = 'rejected';
      pay.adminNote = reason;
      pay.reviewedBy = caller.uid;
      pay.updatedAtMs = Date.now();

      const ledger = readPaymentLedger();
      ledger[pay.utrNumber] = {
        paymentId: pay.paymentId,
        userId: pay.userId,
        plan: pay.plan,
        amount: pay.amount,
        utrNumber: pay.utrNumber,
        status: 'rejected',
        verifiedBy: caller.uid,
        updatedAt: new Date().toISOString(),
      };
      writePaymentLedger(ledger);

      appendNotification(store, {
        recipientId: pay.userId,
        type: 'payment',
        title: 'Payment Verification Rejected',
        body: `UTR ${pay.utrNumber} was rejected: ${reason}`,
        link: 'payment-status',
      });
      writeAppStore(store);
    }
    res.json({ ok: true });
  };

  app.post('/api/admin/payments/:paymentId/reject', rejectPaymentHandler);
  app.post('/api/payments/reject', rejectPaymentHandler);

  app.post('/api/admin/users/:uid/subscription', async (req: Request, res: Response) => {
    const caller = await verifyBearerCaller(req.headers.authorization);
    if (!caller || caller.role !== 'admin') {
      res.status(403).json({ error: 'Admin authorization required.' });
      return;
    }
    const uid = String(req.params.uid || '');
    const body = req.body as { action?: unknown };
    const store = readAppStore();
    const targetUser = store.users[uid];
    if (!targetUser) {
      res.status(404).json({ error: 'User not found.' });
      return;
    }

    const nowMs = Date.now();
    if (body.action === 'revoke') {
      targetUser.subscriptionStatus = 'revoked';
      targetUser.subscriptionExpiresAtMs = nowMs - 1000;
      targetUser.updatedAtMs = nowMs;
      appendNotification(store, {
        recipientId: uid,
        type: 'subscription',
        title: 'Subscription Updated',
        body: 'Your subscription access has been revoked by the creator.',
        link: 'dashboard',
      });
    } else if (isPlanId(body.action)) {
      const spec = PLAN_CATALOG[body.action];
      const currExp = targetUser.subscriptionExpiresAtMs ?? 0;
      const base = currExp > nowMs ? currExp : nowMs;
      targetUser.subscriptionPlan = spec.id;
      targetUser.subscriptionStatus = 'active';
      targetUser.subscriptionStartAtMs =
        currExp > nowMs && targetUser.subscriptionStartAtMs ? targetUser.subscriptionStartAtMs : nowMs;
      targetUser.subscriptionExpiresAtMs = base + spec.durationDays * 24 * 60 * 60 * 1000;
      targetUser.updatedAtMs = nowMs;
      appendNotification(store, {
        recipientId: uid,
        type: 'subscription',
        title: 'Subscription Activated ❤️',
        body: `Your ${spec.name} plan (${spec.durationDays} days) is active.`,
        link: 'chat',
      });
    } else {
      res.status(400).json({ error: 'Invalid subscription action.' });
      return;
    }

    writeAppStore(store);
    res.json({ ok: true, user: sanitizeUser(targetUser) });
  });

  app.post('/api/admin/users/:uid/block', async (req: Request, res: Response) => {
    const caller = await verifyBearerCaller(req.headers.authorization);
    if (!caller || caller.role !== 'admin') {
      res.status(403).json({ error: 'Admin authorization required.' });
      return;
    }
    const uid = String(req.params.uid || '');
    const store = readAppStore();
    const targetUser = store.users[uid];
    if (!targetUser) {
      res.status(404).json({ error: 'User not found.' });
      return;
    }
    const body = req.body as { blocked?: unknown };
    const nextBlocked = typeof body.blocked === 'boolean' ? body.blocked : !targetUser.isBlocked;
    targetUser.isBlocked = nextBlocked;
    targetUser.updatedAtMs = Date.now();
    if (store.conversations[uid]) {
      store.conversations[uid].isBlocked = nextBlocked;
      store.conversations[uid].updatedAtMs = Date.now();
    }
    writeAppStore(store);
    res.json({ ok: true, isBlocked: nextBlocked });
  });

  app.delete('/api/admin/users/:uid', async (req: Request, res: Response) => {
    const caller = await verifyBearerCaller(req.headers.authorization);
    if (!caller || caller.role !== 'admin') {
      res.status(403).json({ error: 'Admin authorization required.' });
      return;
    }
    const uid = String(req.params.uid || '');
    const store = readAppStore();
    if (!store.users[uid]) {
      res.status(404).json({ error: 'User not found.' });
      return;
    }
    delete store.users[uid];
    delete store.conversations[uid];
    delete store.messages[uid];
    writeAppStore(store);
    res.json({ ok: true });
  });

  // Admin Private Chat Inbox routes
  app.get('/api/admin/conversations/:userId/messages', async (req: Request, res: Response) => {
    const caller = await verifyBearerCaller(req.headers.authorization);
    if (!caller || caller.role !== 'admin') {
      res.status(403).json({ error: 'Admin authorization required.' });
      return;
    }
    const userId = String(req.params.userId || '');
    const store = readAppStore();
    const u = store.users[userId];
    let conv = store.conversations[userId] || null;
    if (!conv && u) {
      conv = {
        userId,
        userName: u.displayName,
        userUsername: u.username || '',
        userPhone: u.phone || '',
        userAvatar: u.avatarUrl || '',
        lastMessage: 'Start a conversation',
        lastMessageType: 'system',
        lastMessageAtMs: Date.now(),
        unreadForCreator: 0,
        unreadForUser: 0,
        userTyping: false,
        creatorTyping: false,
        userLastSeenMs: u.updatedAtMs || Date.now(),
        isBlocked: u.isBlocked,
        updatedAtMs: Date.now(),
      };
    } else if (conv && u) {
      conv = {
        ...conv,
        userName: u.displayName,
        userUsername: u.username || conv.userUsername || '',
        userPhone: u.phone || conv.userPhone || '',
        userAvatar: u.avatarUrl || conv.userAvatar || '',
      };
    }
    res.json({
      conversation: conv,
      messages: (store.messages[userId] || []).slice(-150),
    });
  });

  app.post('/api/admin/conversations/:userId/messages', async (req: Request, res: Response) => {
    const caller = await verifyBearerCaller(req.headers.authorization);
    if (!caller || caller.role !== 'admin') {
      res.status(403).json({ error: 'Admin authorization required.' });
      return;
    }
    const userId = String(req.params.userId || '');
    const store = readAppStore();
    const targetUser = store.users[userId];
    if (!targetUser) {
      res.status(404).json({ error: 'Subscriber conversation not found.' });
      return;
    }

    const body = req.body as { type?: unknown; text?: unknown; mediaUrl?: unknown; voiceDuration?: unknown };
    const msgType =
      body.type === 'image' || body.type === 'voice' || body.type === 'video' ? body.type : 'text';
    const text = typeof body.text === 'string' ? body.text.trim().slice(0, 2000) : '';
    const mediaUrl = typeof body.mediaUrl === 'string' ? body.mediaUrl.trim().slice(0, 2048) : '';
    const voiceDuration = Math.min(600, Math.max(0, Number(body.voiceDuration) || 0));

    if (msgType === 'text' && !text) {
      res.status(400).json({ error: 'Message text required.' });
      return;
    }
    if ((msgType === 'image' || msgType === 'voice' || msgType === 'video') && !mediaUrl) {
      res.status(400).json({ error: 'Media URL is required.' });
      return;
    }

    const now = Date.now();
    const summary =
      msgType === 'image'
        ? 'Sent a photo'
        : msgType === 'video'
        ? 'Sent a video'
        : msgType === 'voice'
        ? `Voice message (${voiceDuration}s)`
        : text.slice(0, 120);

    const conv = store.conversations[userId] || {
      userId,
      userName: targetUser.displayName,
      userUsername: targetUser.username || '',
      userPhone: targetUser.phone || '',
      userAvatar: targetUser.avatarUrl || '',
      lastMessage: summary,
      lastMessageType: msgType,
      lastMessageAtMs: now,
      unreadForCreator: 0,
      unreadForUser: 0,
      userTyping: false,
      creatorTyping: false,
      userLastSeenMs: now,
      isBlocked: targetUser.isBlocked,
      updatedAtMs: now,
    };

    conv.userName = targetUser.displayName;
    conv.userUsername = targetUser.username || '';
    conv.userPhone = targetUser.phone || '';
    conv.userAvatar = targetUser.avatarUrl || '';
    conv.lastMessage = summary;
    conv.lastMessageType = msgType;
    conv.lastMessageAtMs = now;
    conv.unreadForCreator = 0;
    conv.unreadForUser = (conv.unreadForUser || 0) + 1;
    conv.creatorTyping = false;
    conv.updatedAtMs = now;
    store.conversations[userId] = conv;

    const msg: StoredChatMessage = {
      id: `msg_${now}_${crypto.randomBytes(3).toString('hex')}`,
      senderId: caller.uid,
      senderRole: 'creator',
      type: msgType,
      text,
      mediaUrl,
      voiceDuration,
      isRead: false,
      deletedBySender: false,
      createdAtMs: now,
    };
    if (!store.messages[userId]) store.messages[userId] = [];
    store.messages[userId].push(msg);

    appendNotification(store, {
      recipientId: userId,
      type: 'message',
      title: `New message from ${store.creatorProfiles.main?.name || 'Creator'}`,
      body: summary,
      link: 'chat',
    });
    writeAppStore(store);
    res.json({ ok: true, message: msg, conversation: conv });
  });

  app.patch('/api/admin/conversations/:userId/state', async (req: Request, res: Response) => {
    const caller = await verifyBearerCaller(req.headers.authorization);
    if (!caller || caller.role !== 'admin') {
      res.status(403).json({ error: 'Admin authorization required.' });
      return;
    }
    const userId = String(req.params.userId || '');
    const store = readAppStore();
    const conv = store.conversations[userId];
    if (!conv) {
      res.json({ ok: true });
      return;
    }
    const body = req.body as { typing?: unknown; markRead?: unknown };
    let changed = false;
    if (typeof body.typing === 'boolean' && conv.creatorTyping !== body.typing) {
      conv.creatorTyping = body.typing;
      conv.updatedAtMs = Date.now();
      changed = true;
    }
    if (body.markRead === true) {
      (store.messages[userId] || []).forEach((m) => {
        if (m.senderRole === 'user' && !m.isRead) {
          m.isRead = true;
          changed = true;
        }
      });
      if (conv.unreadForCreator !== 0) {
        conv.unreadForCreator = 0;
        changed = true;
      }
    }
    if (changed) writeAppStore(store);
    res.json({ ok: true });
  });

  app.delete('/api/admin/conversations/:userId/messages/:msgId', async (req: Request, res: Response) => {
    const caller = await verifyBearerCaller(req.headers.authorization);
    if (!caller || caller.role !== 'admin') {
      res.status(403).json({ error: 'Admin authorization required.' });
      return;
    }
    const userId = String(req.params.userId || '');
    const msgId = String(req.params.msgId || '');
    const store = readAppStore();
    const target = (store.messages[userId] || []).find((m) => m.id === msgId);
    if (target) {
      target.deletedBySender = true;
      target.text = 'Message deleted';
      target.mediaUrl = '';
      writeAppStore(store);
    }
    res.json({ ok: true });
  });

  // Admin Creator Profile, Site Settings, Exclusive, Reviews, Broadcast, Reports
  app.put('/api/admin/creator-profile', async (req: Request, res: Response) => {
    const caller = await verifyBearerCaller(req.headers.authorization);
    if (!caller || caller.role !== 'admin') {
      res.status(403).json({ error: 'Admin authorization required.' });
      return;
    }
    const store = readAppStore();
    const curr = store.creatorProfiles.main || DEFAULT_CREATOR_PROFILE;
    const body = req.body as Partial<StoredCreatorProfile>;
    store.creatorProfiles.main = {
      ...curr,
      ...body,
      name: typeof body.name === 'string' && body.name.trim() ? body.name.trim().slice(0, 80) : curr.name,
      followersCount:
        typeof body.followersCount === 'number' ? Math.max(0, body.followersCount) : curr.followersCount,
      subscribersCount:
        typeof body.subscribersCount === 'number'
          ? Math.max(0, body.subscribersCount)
          : curr.subscribersCount,
      customRating:
        typeof body.customRating === 'number'
          ? Math.min(5, Math.max(1, Number(body.customRating.toFixed(1))))
          : curr.customRating,
      customReviewsCount:
        typeof body.customReviewsCount === 'number'
          ? Math.max(0, Math.round(body.customReviewsCount))
          : curr.customReviewsCount,
      interests: Array.isArray(body.interests)
        ? body.interests.map((s) => String(s).trim()).filter(Boolean).slice(0, 12)
        : curr.interests,
      updatedAtMs: Date.now(),
    };
    writeAppStore(store);
    res.json({ ok: true, creatorProfile: store.creatorProfiles.main });
  });

  app.put('/api/admin/site-settings', async (req: Request, res: Response) => {
    const caller = await verifyBearerCaller(req.headers.authorization);
    if (!caller || caller.role !== 'admin') {
      res.status(403).json({ error: 'Admin authorization required.' });
      return;
    }
    const store = readAppStore();
    const body = req.body as Partial<StoredSiteSettings>;
    store.siteSettings = {
      ...store.siteSettings,
      ...body,
      trialPrice: 25,
      monthlyPrice: 99,
      yearlyPrice: 999,
      premiumPrice: 1999,
      updatedAtMs: Date.now(),
    };
    writeAppStore(store);
    res.json({ ok: true, siteSettings: store.siteSettings });
  });

  app.post('/api/admin/exclusive', async (req: Request, res: Response) => {
    const caller = await verifyBearerCaller(req.headers.authorization);
    if (!caller || caller.role !== 'admin') {
      res.status(403).json({ error: 'Admin authorization required.' });
      return;
    }
    const body = req.body as {
      title?: unknown;
      description?: unknown;
      category?: unknown;
      mediaUrl?: unknown;
      fullText?: unknown;
    };
    const title = typeof body.title === 'string' ? body.title.trim().slice(0, 120) : '';
    const category =
      body.category === 'photos' || body.category === 'videos' || body.category === 'voice'
        ? body.category
        : 'messages';
    if (!title) {
      res.status(400).json({ error: 'Title is required.' });
      return;
    }
    const mediaUrl = typeof body.mediaUrl === 'string' ? body.mediaUrl.trim().slice(0, 2048) : '';
    const now = Date.now();
    const contentId = `exc_${now}_${crypto.randomBytes(3).toString('hex')}`;
    const store = readAppStore();
    store.exclusiveContent[contentId] = {
      contentId,
      title,
      description: typeof body.description === 'string' ? body.description.trim().slice(0, 400) : '',
      category,
      previewTint: 'radial-gradient(circle at 35% 30%, rgba(255,30,122,0.5), #1A0814 75%)',
      previewUrl: category === 'photos' ? mediaUrl : '',
      requiredPlan: 'any',
      isVisible: true,
      mediaUrl,
      fullText: typeof body.fullText === 'string' ? body.fullText.trim().slice(0, 3000) : '',
      durationLabel: category === 'voice' ? 'Audio Drop' : '',
      createdAtMs: now,
      updatedAtMs: now,
    };
    writeAppStore(store);
    res.json({ ok: true, item: store.exclusiveContent[contentId] });
  });

  app.patch('/api/admin/exclusive/:id', async (req: Request, res: Response) => {
    const caller = await verifyBearerCaller(req.headers.authorization);
    if (!caller || caller.role !== 'admin') {
      res.status(403).json({ error: 'Admin authorization required.' });
      return;
    }
    const id = String(req.params.id || '');
    const store = readAppStore();
    const item = store.exclusiveContent[id];
    if (!item) {
      res.status(404).json({ error: 'Item not found.' });
      return;
    }
    const body = req.body as { isVisible?: unknown };
    if (typeof body.isVisible === 'boolean') {
      item.isVisible = body.isVisible;
      item.updatedAtMs = Date.now();
      writeAppStore(store);
    }
    res.json({ ok: true });
  });

  app.delete('/api/admin/exclusive/:id', async (req: Request, res: Response) => {
    const caller = await verifyBearerCaller(req.headers.authorization);
    if (!caller || caller.role !== 'admin') {
      res.status(403).json({ error: 'Admin authorization required.' });
      return;
    }
    const id = String(req.params.id || '');
    const store = readAppStore();
    delete store.exclusiveContent[id];
    writeAppStore(store);
    res.json({ ok: true });
  });

  app.patch('/api/admin/reviews/:id', async (req: Request, res: Response) => {
    const caller = await verifyBearerCaller(req.headers.authorization);
    if (!caller || caller.role !== 'admin') {
      res.status(403).json({ error: 'Admin authorization required.' });
      return;
    }
    const id = String(req.params.id || '');
    const store = readAppStore();
    const rev = store.reviews[id];
    if (!rev) {
      res.status(404).json({ error: 'Review not found.' });
      return;
    }
    const body = req.body as { approved?: unknown; adminReply?: unknown };
    if (typeof body.approved === 'boolean') rev.approved = body.approved;
    if (typeof body.adminReply === 'string') rev.adminReply = body.adminReply.trim().slice(0, 500);
    rev.updatedAtMs = Date.now();
    writeAppStore(store);
    res.json({ ok: true });
  });

  app.post('/api/admin/broadcast', async (req: Request, res: Response) => {
    const caller = await verifyBearerCaller(req.headers.authorization);
    if (!caller || caller.role !== 'admin') {
      res.status(403).json({ error: 'Admin authorization required.' });
      return;
    }
    const body = req.body as { title?: unknown; body?: unknown };
    const title = typeof body.title === 'string' ? body.title.trim().slice(0, 120) : '';
    const msg = typeof body.body === 'string' ? body.body.trim().slice(0, 500) : '';
    if (!title || !msg) {
      res.status(400).json({ error: 'Title and message required.' });
      return;
    }
    const store = readAppStore();
    const targets = Object.values(store.users).filter((u) => !u.isBlocked).slice(0, 100);
    targets.forEach((u) => {
      appendNotification(store, {
        recipientId: u.uid,
        type: 'announcement',
        title,
        body: msg,
        link: 'exclusive',
      });
    });
    writeAppStore(store);
    res.json({ ok: true, count: targets.length });
  });

  app.patch('/api/admin/reports/:id', async (req: Request, res: Response) => {
    const caller = await verifyBearerCaller(req.headers.authorization);
    if (!caller || caller.role !== 'admin') {
      res.status(403).json({ error: 'Admin authorization required.' });
      return;
    }
    const id = String(req.params.id || '');
    const store = readAppStore();
    const rep = store.reports[id];
    if (rep) {
      const body = req.body as { status?: unknown };
      rep.status = body.status === 'resolved' ? 'resolved' : 'open';
      writeAppStore(store);
    }
    res.json({ ok: true });
  });

  // Authenticated & validated media upload endpoint
  app.post('/api/upload', async (req: Request, res: Response) => {
    const clientIp = req.ip || 'unknown';
    if (!checkRateLimit(`upload:${clientIp}`, 40)) {
      res.status(429).json({ error: 'Too many uploads. Please wait a minute and try again.' });
      return;
    }

    const caller = await verifyBearerCaller(req.headers.authorization);
    if (!caller) {
      res.status(401).json({ error: 'Please sign in to upload media.' });
      return;
    }

    const body = req.body as {
      category?: unknown;
      mimeType?: unknown;
      base64Data?: unknown;
    };

    const category = typeof body.category === 'string' ? body.category.trim() : '';
    const mimeType = typeof body.mimeType === 'string' ? body.mimeType.split(';')[0].trim().toLowerCase() : '';
    const base64Data = typeof body.base64Data === 'string' ? body.base64Data.trim() : '';

    if (!ALLOWED_CATEGORIES.has(category)) {
      res.status(400).json({ error: 'Invalid upload category.' });
      return;
    }

    const ext = MIME_TO_EXT[mimeType];
    if (!ext) {
      res.status(400).json({ error: 'Unsupported file format. Upload JPG, PNG, WebP, MP3, M4A, WebM, or MP4.' });
      return;
    }

    if (!base64Data) {
      res.status(400).json({ error: 'Empty file payload.' });
      return;
    }

    const cleanBase64 = base64Data.includes(',') ? base64Data.split(',')[1] : base64Data;
    const buffer = Buffer.from(cleanBase64, 'base64');
    if (buffer.length === 0 || buffer.length > MAX_UPLOAD_BYTES) {
      res.status(400).json({ error: 'File must be between 1 byte and 15 MB.' });
      return;
    }

    const fileId = `${crypto.randomUUID()}.${ext}`;
    const categoryDir = path.resolve(UPLOADS_ROOT, category);
    if (!categoryDir.startsWith(UPLOADS_ROOT + path.sep)) {
      res.status(400).json({ error: 'Invalid directory path.' });
      return;
    }
    fs.mkdirSync(categoryDir, { recursive: true });

    const destPath = path.resolve(categoryDir, fileId);
    if (!destPath.startsWith(categoryDir + path.sep)) {
      res.status(400).json({ error: 'Invalid file path.' });
      return;
    }

    fs.writeFileSync(destPath, buffer);
    res.json({ url: `/api/media/${category}/${fileId}`, size: buffer.length, mimeType });
  });

  // Safe static media serving with strict path confinement
  app.get('/api/media/:category/:filename', (req: Request, res: Response) => {
    const category = String(req.params.category || '');
    const filename = String(req.params.filename || '');

    if (!ALLOWED_CATEGORIES.has(category) || !/^[a-zA-Z0-9_-]+\.[a-z0-9]+$/.test(filename)) {
      res.status(400).json({ error: 'Invalid media path.' });
      return;
    }

    const categoryDir = path.resolve(UPLOADS_ROOT, category);
    const filePath = path.resolve(categoryDir, filename);
    if (!filePath.startsWith(categoryDir + path.sep)) {
      res.status(403).json({ error: 'Forbidden path.' });
      return;
    }

    if (!fs.existsSync(filePath)) {
      res.status(404).json({ error: 'Media not found.' });
      return;
    }

    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Cache-Control', 'public, max-age=86400');
    res.sendFile(filePath);
  });

  const isProd = process.env.NODE_ENV === 'production';
  if (isProd) {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req: Request, res: Response) => {
      res.sendFile(path.resolve(distDir, 'index.html'));
    });
  } else {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`TalkToMe server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start TalkToMe server:', err);
  process.exit(1);
});
