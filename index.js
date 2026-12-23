/**
 * ============================================================================
 *  LASRP Security  ·  anti-nuke · anti-raid · anti-doxx  (Components V2)
 *  Requires: discord.js ^14.22.1, dotenv
 * ============================================================================
 *
 *  ANTI-NUKE   Reads the audit log live. When someone who is not trusted deletes / creates / edits
 *              too many channels or roles, bans / kicks too many people, hands out admin, adds a bot,
 *              makes a webhook or changes server settings, they are stopped at once (quarantined,
 *              kicked or banned) and their damage is undone: deleted channels and roles are rebuilt
 *              (with their permissions and members), bans are lifted, edits are reverted.
 *  ANTI-RAID   Spots join waves and turns on raid mode: new joiners are kicked, invites and DMs are
 *              paused, the verification level goes up. Very new accounts can be flagged or removed.
 *  ANTI-DOXX   Deletes messages with personal info (home addresses, phone numbers, SSNs, card numbers,
 *              IP addresses, GPS coordinates, emails, protected real names) and IP-logger links,
 *              punishes the poster and logs it WITHOUT the info. Edits, nicknames and thread names too.
 *  CHAT        Spam, mass mentions, @everyone attempts, invite links, scam / phishing links,
 *              link shorteners, dangerous files (.exe ...), new-member link / media limits,
 *              hijacked webhooks.
 *  HR REVIEW   A flagged message is deleted, then a card in the same channel asks HR (HR_ROLE_IDS)
 *              "send it?" with Yes / No / View. Yes re-sends the message with its pictures, No keeps it deleted.
 *  PANIC       /security panic on (or !panic) strips dangerous permissions from every role, locks
 *              every channel and pauses invites. /security panic off (or !unpanic) undoes it.
 *
 *  Every setting lives in .env (Railway Variables). Who is trusted can ONLY be changed there,
 *  never from Discord, so a hacked staff account cannot whitelist itself.
 */

const path = require('path');
require('dotenv').config({ path: path.join(__dirname, '.env') });

const fs = require('fs');
const crypto = require('crypto');
const {
  ActionRowBuilder,
  AuditLogEvent,
  ButtonBuilder,
  ButtonStyle,
  ChannelType,
  Client,
  ContainerBuilder,
  GatewayIntentBits,
  GuildVerificationLevel,
  MessageFlags,
  OverwriteType,
  Partials,
  PermissionFlagsBits,
  Routes,
  SeparatorBuilder,
  SeparatorSpacingSize,
  SlashCommandBuilder,
  TextDisplayBuilder,
} = require('discord.js');

/* ================================================================== */
/* CONFIG (.env)                                                       */
/* ================================================================== */

const raw = (k) =>
  String(process.env[k] ?? '')
    .trim()
    .replace(/^["']|["']$/g, '');
const str = (k, d = '') => raw(k) || d;
const bool = (k, d) => {
  const v = raw(k).toLowerCase();
  if (!v) return d;
  return ['true', 'yes', 'on', '1'].includes(v);
};
const int = (k, d, min = -Infinity, max = Infinity) => {
  const v = raw(k);
  const n = v === '' ? NaN : Number(v);
  return Number.isFinite(n) ? Math.min(max, Math.max(min, Math.floor(n))) : d;
};
const ids = (k) => [...new Set(raw(k).match(/\d{17,20}/g) || [])];
const list = (k, d = '') =>
  (raw(k) || d)
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
const choice = (k, d, options) => {
  const v = raw(k).toLowerCase();
  return options.includes(v) ? v : d;
};
function parseColor(v) {
  const s = String(v ?? '')
    .trim()
    .replace(/^#|^0x/i, '');
  return /^[0-9a-f]{6}$/i.test(s) ? parseInt(s, 16) : null;
}
function permsFrom(k, d) {
  let bits = 0n;
  const bad = [];
  for (const name of list(k, d)) {
    const want = name.toLowerCase().replace(/[\s_]/g, '');
    const key = Object.keys(PermissionFlagsBits).find((p) => p.toLowerCase() === want);
    if (key) bits |= PermissionFlagsBits[key];
    else bad.push(name);
  }
  if (bad.length) console.warn(`[config] ${k}: unknown permission name(s): ${bad.join(', ')}`);
  return bits;
}

const ACTIONS = ['none', 'log', 'delete', 'warn', 'timeout', 'quarantine', 'kick', 'ban'];

// name, default limit, what it means. A limit is the most allowed in the window; one more triggers.
// 0 = the first one triggers. -1 = off.
const LIMITS = {
  channelDelete: ['LIMIT_CHANNEL_DELETE', 2, 'deleted channels'],
  channelCreate: ['LIMIT_CHANNEL_CREATE', 4, 'created channels'],
  channelUpdate: ['LIMIT_CHANNEL_UPDATE', 8, 'edited channels or channel permissions'],
  roleDelete: ['LIMIT_ROLE_DELETE', 2, 'deleted roles'],
  roleCreate: ['LIMIT_ROLE_CREATE', 4, 'created roles'],
  roleUpdate: ['LIMIT_ROLE_UPDATE', 6, 'edited roles'],
  rolePerms: ['LIMIT_ROLE_PERMISSIONS', 0, 'gave a role dangerous permissions'],
  adminGrant: ['LIMIT_DANGEROUS_ROLE_GIVE', 0, 'gave someone a role with dangerous permissions'],
  derole: ['LIMIT_ROLE_REMOVALS', 10, 'took roles away from members'],
  ban: ['LIMIT_BAN', 3, 'banned members'],
  unban: ['LIMIT_UNBAN', 5, 'unbanned members'],
  kick: ['LIMIT_KICK', 3, 'kicked members'],
  prune: ['LIMIT_PRUNE', 0, 'pruned members'],
  timeout: ['LIMIT_TIMEOUT', 5, 'timed out members'],
  webhook: ['LIMIT_WEBHOOK_CREATE', 1, 'created webhooks'],
  emoji: ['LIMIT_EMOJI_DELETE', 3, 'deleted emojis or stickers'],
  server: ['LIMIT_SERVER_UPDATE', 0, 'changed server settings'],
  automod: ['LIMIT_AUTOMOD_CHANGE', 1, 'changed or deleted AutoMod rules'],
  botAdd: ['LIMIT_BOT_ADD', 0, 'added a bot'],
  bulkDelete: ['LIMIT_BULK_DELETE', 5, 'bulk deleted messages'],
};

const C = {
  token: raw('DISCORD_TOKEN'),
  guildId: (raw('GUILD_ID').match(/\d{17,20}/) || [''])[0],
  name: str('SERVER_NAME', 'Los Angeles State Roleplay'),
  prefix: str('COMMAND_PREFIX', '!'),
  color: parseColor(raw('EMBED_COLOR')) ?? 0x092b6d,

  // trust
  admins: new Set(ids('SECURITY_ADMIN_IDS')),
  whitelist: new Set(ids('WHITELIST_USER_IDS')),
  viewRoles: ids('SECURITY_VIEW_ROLE_IDS'),
  moderationBots: new Set(ids('MODERATION_BOT_IDS')),

  // alerts
  logChannelId: ids('SECURITY_LOG_CHANNEL_ID')[0] || '',
  pingRoles: ids('ALERT_PING_ROLE_IDS'),
  dmOwner: bool('ALERT_DM_OWNER', true),
  dmIds: ids('ALERT_DM_IDS'),

  quarantineRoleId: ids('QUARANTINE_ROLE_ID')[0] || '',
  enforceQuarantine: bool('ENFORCE_QUARANTINE', true),

  nuke: {
    enabled: bool('ANTINUKE_ENABLED', true),
    windowMs: int('NUKE_WINDOW_SECONDS', 60, 10, 3600) * 1000,
    punishment: choice('ANTINUKE_PUNISHMENT', 'quarantine', ['quarantine', 'strip', 'kick', 'ban']),
    botPunishment: choice('BOT_PUNISHMENT', 'ban', ['kick', 'ban']),
    autoRestore: bool('AUTO_RESTORE', true),
    autoPanic: bool('AUTO_PANIC', false),
    antiBotAdd: bool('ANTI_BOT_ADD', true),
    allowedBots: new Set(ids('ALLOWED_BOT_IDS')),
    webhookProtection: bool('WEBHOOK_PROTECTION', true),
    protectServer: bool('PROTECT_SERVER_SETTINGS', true),
    dangerousPerms: permsFrom(
      'DANGEROUS_PERMS',
      'Administrator,ManageGuild,ManageRoles,ManageChannels,ManageWebhooks,BanMembers,KickMembers,MentionEveryone',
    ),
    grantPerms: permsFrom('DANGEROUS_GRANT_PERMS', 'Administrator,ManageGuild,ManageRoles,ManageWebhooks'),
    limits: Object.fromEntries(
      Object.entries(LIMITS).map(([k, [envKey, d, label]]) => [k, { limit: int(envKey, d, -1, 100), label, envKey }]),
    ),
  },

  raid: {
    enabled: bool('ANTIRAID_ENABLED', true),
    joins: int('RAID_JOIN_THRESHOLD', 8, 2, 200),
    seconds: int('RAID_JOIN_SECONDS', 15, 3, 600),
    action: choice('RAID_ACTION', 'kick', ['none', 'log', 'timeout', 'quarantine', 'kick', 'ban']),
    minutes: int('RAID_MODE_MINUTES', 10, 1, 1440),
    pauseInvites: bool('RAID_PAUSE_INVITES', true),
    pauseDms: bool('RAID_PAUSE_DMS', true),
    raiseVerification: bool('RAID_RAISE_VERIFICATION', true),
    verification: choice('RAID_VERIFICATION_LEVEL', 'high', ['medium', 'high', 'very_high']),
    minAgeDays: int('MIN_ACCOUNT_AGE_DAYS', 7, 0, 3650),
    youngAction: choice('YOUNG_ACCOUNT_ACTION', 'log', ['none', 'log', 'timeout', 'quarantine', 'kick', 'ban']),
    dmText: str('RAID_DM_MESSAGE', 'The server is in raid protection mode right now. Please try joining again later.'),
  },

  doxx: {
    enabled: bool('ANTIDOXX_ENABLED', true),
    detect: new Set(list('DOXX_DETECT', 'ssn,card,phone,ip,email,address,coords,iplogger,terms,threats').map((s) => s.toLowerCase())),
    actions: {
      high: choice('DOXX_ACTION_HIGH', 'quarantine', ACTIONS),
      medium: choice('DOXX_ACTION_MEDIUM', 'timeout', ACTIONS),
      low: choice('DOXX_ACTION_LOW', 'delete', ACTIONS),
      threat: choice('DOXX_THREAT_ACTION', 'delete', ACTIONS),
    },
    timeoutMinutes: int('DOXX_TIMEOUT_MINUTES', 60, 1, 40320),
    purgeMinutes: int('DOXX_PURGE_MINUTES', 10, 0, 60),
    ignoreChannels: ids('DOXX_IGNORE_CHANNEL_IDS'),
    bypassRoles: ids('DOXX_BYPASS_ROLE_IDS'),
    terms: list('PROTECTED_TERMS')
      .map((t) => t.toLowerCase())
      .filter((t) => t.length >= 3),
    checkNames: bool('DOXX_CHECK_NAMES', true),
  },

  filters: {
    enabled: bool('CHAT_FILTER_ENABLED', true),
    bypassRoles: ids('FILTER_BYPASS_ROLE_IDS'),
    ignoreChannels: ids('FILTER_IGNORE_CHANNEL_IDS'),
    dmUsers: bool('FILTER_DM_USERS', true),
    spamMax: int('SPAM_MAX_MESSAGES', 6, 2, 50),
    spamSeconds: int('SPAM_SECONDS', 5, 2, 60),
    spamDupes: int('SPAM_DUPLICATES', 4, 2, 20),
    spamAction: choice('SPAM_ACTION', 'timeout', ACTIONS),
    timeoutMinutes: int('SPAM_TIMEOUT_MINUTES', 10, 1, 40320),
    maxMentions: int('MAX_MENTIONS', 5, 0, 50),
    mentionAction: choice('MENTION_ACTION', 'timeout', ACTIONS),
    blockEveryone: bool('BLOCK_EVERYONE_ATTEMPTS', true),
    blockInvites: bool('BLOCK_INVITES', true),
    allowedInvites: new Set(list('ALLOWED_INVITE_CODES').map((s) => s.toLowerCase())),
    blockShorteners: bool('BLOCK_SHORTENERS', true),
    blockPhishing: bool('BLOCK_PHISHING', true),
    phishingAction: choice('PHISHING_ACTION', 'quarantine', ACTIONS),
    blockFiles: bool('BLOCK_DANGEROUS_FILES', true),
    fileAction: choice('DANGEROUS_FILE_ACTION', 'quarantine', ACTIONS),
    blockedDomains: list('BLOCKED_DOMAINS').map((s) => s.toLowerCase()),
    allowedDomains: list('ALLOWED_DOMAINS').map((s) => s.toLowerCase()),
    linkAction: choice('LINK_ACTION', 'delete', ACTIONS),
    newLinkMinutes: int('NEW_MEMBER_LINK_MINUTES', 10, 0, 10080),
    newMediaMinutes: int('NEW_MEMBER_MEDIA_MINUTES', 0, 0, 10080),
    maxLines: int('MAX_MESSAGE_LINES', 15, 0, 500),
    linesAction: choice('LINES_ACTION', 'delete', ACTIONS),
    webhookSpam: bool('WEBHOOK_SPAM_PROTECTION', true),
    allowedWebhooks: new Set(ids('ALLOWED_WEBHOOK_IDS')),
  },

  review: {
    enabled: bool('HR_REVIEW_ENABLED', true),
    hrRoles: ids('HR_ROLE_IDS'),
    pingHr: bool('REVIEW_PING_HR', false),
    minutes: int('REVIEW_EXPIRE_MINUTES', 60, 1, 1440),
    // most serious doxx level HR may re-send: 0 none, 1 low, 2 medium, 3 high
    doxx: { none: 0, low: 1, medium: 2, high: 3 }[choice('REVIEW_DOXX', 'medium', ['none', 'low', 'medium', 'high'])],
    skip: new Set(list('REVIEW_SKIP', 'spam').map((x) => x.toLowerCase())),
    maxFileMb: int('REVIEW_MAX_FILE_MB', 10, 1, 100),
  },

  panic: {
    perms: permsFrom(
      'PANIC_PERMS',
      'Administrator,ManageGuild,ManageRoles,ManageChannels,ManageWebhooks,BanMembers,KickMembers,ModerateMembers,MentionEveryone,ManageGuildExpressions,ManageMessages,ManageNicknames,ManageThreads,ManageEvents',
    ),
    lockChannels: bool('PANIC_LOCK_CHANNELS', true),
    pauseInvites: bool('PANIC_PAUSE_INVITES', true),
  },

  lockIgnore: ids('LOCKDOWN_IGNORE_CHANNEL_IDS'),
  backupMinutes: int('BACKUP_INTERVAL_MINUTES', 60, 10, 1440),
};

/* ================================================================== */
/* STATE (security.json, on the Railway Volume when one is attached)   */
/* ================================================================== */

const DATA_DIR = process.env.RAILWAY_VOLUME_MOUNT_PATH || path.join(__dirname, 'data');
const STATE_FILE = path.join(DATA_DIR, 'security.json');
const state = { quarantine: {}, incidents: [], backup: null, backupPrev: null, lockdown: null, panic: null, raid: null };

function loadState() {
  try {
    Object.assign(state, JSON.parse(fs.readFileSync(STATE_FILE, 'utf8')));
  } catch {
    /* first run */
  }
  state.quarantine ||= {};
  state.incidents ||= [];
}

// written to a temp file first, then renamed, so a crash can never leave a half-written file
function save() {
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    const tmp = `${STATE_FILE}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(state));
    fs.renameSync(tmp, STATE_FILE);
  } catch (err) {
    console.error('[state] could not save:', err.message);
  }
}

/* ================================================================== */
/* UI HELPERS (Components V2)                                          */
/* ================================================================== */

const V2 = MessageFlags.IsComponentsV2;
const EPH = MessageFlags.Ephemeral;
const COLORS = { red: 0xc0392b, dark: 0x8e1b1b, orange: 0xe67e22, yellow: 0xf1c40f, green: 0x2ecc71, grey: 0x2b2d31 };
const text = (c) => new TextDisplayBuilder().setContent(c);
const divider = () => new SeparatorBuilder().setDivider(true).setSpacing(SeparatorSpacingSize.Small);
const unix = (ms) => Math.floor(ms / 1000);
const clip = (s, n) => (String(s).length > n ? `${String(s).slice(0, n - 1)}…` : String(s));
const clean = (s, n = 100) =>
  String(s ?? '')
    .replace(/[`*_~|>\\]/g, '')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, n);
const who = (id) => `<@${id}> · \`${id}\``;
const plural = (n, w) => `${n} ${w}${n === 1 ? '' : 's'}`;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const capFirst = (s) => s.charAt(0).toUpperCase() + s.slice(1);

function card(title, lines, color = C.color) {
  const body = Array.isArray(lines) ? lines.filter(Boolean).join('\n') : String(lines || '');
  return new ContainerBuilder()
    .setAccentColor(color)
    .addTextDisplayComponents(text(clip(`## ${title}\n${body}`, 3800)))
    .addSeparatorComponents(divider())
    .addTextDisplayComponents(text(`-# LASRP Security • <t:${unix(Date.now())}:f>`));
}

/* ================================================================== */
/* CLIENT                                                              */
/* ================================================================== */

const client = new Client({
  intents: [
    GatewayIntentBits.Guilds,
    GatewayIntentBits.GuildMembers, // privileged: joins, roles, nicknames
    GatewayIntentBits.GuildModeration, // bans + the live audit log
    GatewayIntentBits.GuildMessages,
    GatewayIntentBits.MessageContent, // privileged: anti-doxx and chat filters
    GatewayIntentBits.GuildWebhooks,
    GatewayIntentBits.GuildInvites,
    GatewayIntentBits.GuildExpressions ?? GatewayIntentBits.GuildEmojisAndStickers,
  ],
  partials: [Partials.Message, Partials.GuildMember],
});

const G = () => client.guilds.cache.get(C.guildId);

/* ---------------- trust ---------------- */

const isOwner = (id) => Boolean(G()) && id === G().ownerId;
const isSecAdmin = (id) => isOwner(id) || C.admins.has(id);
// trusted = never treated as an attacker by anti-nuke
const isTrusted = (id) => id === client.user?.id || isOwner(id) || C.whitelist.has(id) || C.admins.has(id);
const canView = (member) => isSecAdmin(member.id) || C.viewRoles.some((r) => member.roles.cache.has(r));

const fetchMember = (guild, id, force = false) => guild.members.fetch({ user: id, force }).catch(() => null);
const myTop = (guild) => guild.members.me?.roles.highest.position ?? 0;
const aboveMe = (guild, member) => member.roles.highest.position >= myTop(guild);
// discord.js reports bot roles as not editable, but their permissions can still be changed
const canEditRole = (guild, r) =>
  Boolean(r) && r.id !== guild.id && r.position < myTop(guild) && guild.members.me.permissions.has(PermissionFlagsBits.ManageRoles);
// cannot be punished: owner, trusted, this bot, or anyone above the bot
const untouchable = (guild, member) =>
  !member || member.id === guild.ownerId || isTrusted(member.id) || member.id === client.user.id || aboveMe(guild, member);

/* ---------------- logging + alerts ---------------- */

async function dmComponents(userId, components) {
  try {
    const u = await client.users.fetch(userId);
    await u.send({ components, flags: V2, allowedMentions: { parse: [] } });
    return true;
  } catch {
    return false;
  }
}

// posts to the security log. critical = also DM the owner / ALERT_DM_IDS (works even if the log channel was deleted)
async function secLog(components, { ping = false, critical = false } = {}) {
  let sent = false;
  if (C.logChannelId) {
    try {
      const ch = client.channels.cache.get(C.logChannelId) || (await client.channels.fetch(C.logChannelId));
      const roles = ping ? C.pingRoles : [];
      await ch.send({
        components: roles.length ? [text(roles.map((r) => `<@&${r}>`).join(' ')), ...components] : components,
        flags: V2,
        allowedMentions: { roles },
      });
      sent = true;
    } catch (err) {
      console.error('[log] could not post to SECURITY_LOG_CHANNEL_ID:', err.message);
    }
  }
  if (critical) {
    const targets = new Set(C.dmIds);
    if (C.dmOwner && G()) targets.add(G().ownerId);
    for (const id of targets) await dmComponents(id, components);
  } else if (!sent && !C.logChannelId) {
    // nowhere to log: keep it in the console
  }
}

function addIncident(kind, title, userId, summary) {
  state.incidents.unshift({
    id: crypto.randomBytes(3).toString('hex').toUpperCase(),
    at: Date.now(),
    kind,
    title,
    userId: userId || null,
    summary: clip(summary || '', 300),
  });
  state.incidents = state.incidents.slice(0, 150);
  save();
}

/* ================================================================== */
/* SNAPSHOTS (so deleted things can be rebuilt)                        */
/* ================================================================== */

const recent = { channels: new Map(), roles: new Map(), emojis: new Map() }; // id -> { snap, at }
const roleIdMap = new Map(); // old role id -> rebuilt role id
const channelIdMap = new Map(); // old channel id -> rebuilt channel id
const mapRole = (id) => roleIdMap.get(id) || id;
const mapChannel = (id) => channelIdMap.get(id) || id;

function snapChannel(ch) {
  return {
    id: ch.id,
    name: ch.name,
    type: ch.type,
    parentId: ch.parentId ?? null,
    position: ch.rawPosition ?? ch.position ?? 0,
    topic: ch.topic ?? null,
    nsfw: Boolean(ch.nsfw),
    rateLimitPerUser: ch.rateLimitPerUser ?? 0,
    bitrate: ch.bitrate ?? null,
    userLimit: ch.userLimit ?? null,
    overwrites: ch.permissionOverwrites
      ? [...ch.permissionOverwrites.cache.values()].map((o) => ({
          id: o.id,
          type: o.type,
          allow: o.allow.bitfield.toString(),
          deny: o.deny.bitfield.toString(),
        }))
      : [],
  };
}

function snapRole(r, withMembers = false) {
  return {
    id: r.id,
    name: r.name,
    color: r.colors?.primaryColor ?? r.color ?? 0,
    hoist: r.hoist,
    mentionable: r.mentionable,
    permissions: r.permissions.bitfield.toString(),
    position: r.position,
    members: withMembers
      ? [...r.guild.members.cache.filter((m) => (Array.isArray(m._roles) ? m._roles.includes(r.id) : m.roles.cache.has(r.id))).keys()]
      : [],
  };
}

const backupChannel = (id) => state.backup?.channels?.find((c) => c.id === id) || null;
const backupRole = (id) => state.backup?.roles?.find((r) => r.id === id) || null;

client.on('channelDelete', (ch) => {
  if (ch.guild?.id === C.guildId) recent.channels.set(ch.id, { snap: snapChannel(ch), at: Date.now() });
});
client.on('roleDelete', (r) => {
  if (r.guild.id === C.guildId) recent.roles.set(r.id, { snap: snapRole(r, true), at: Date.now() });
});
client.on('emojiDelete', (e) => {
  if (e.guild?.id === C.guildId) recent.emojis.set(e.id, { snap: { id: e.id, name: e.name, animated: Boolean(e.animated) }, at: Date.now() });
});

/* ---------------- backups ---------------- */

function takeBackup(guild, by = 'auto') {
  const roles = guild.roles.cache.filter((r) => r.id !== guild.id && !r.managed).map((r) => snapRole(r));
  const channels = guild.channels.cache.filter((c) => !c.isThread()).map((c) => snapChannel(c));
  const prev = state.backup;
  if (by === 'auto') {
    // never overwrite a good backup with a damaged server
    if (state.panic?.active) return { skipped: 'panic mode is on' };
    if (state.incidents.some((x) => x.kind === 'nuke' && Date.now() - x.at < 30 * 60_000)) return { skipped: 'a nuke was stopped in the last 30 minutes' };
    if (prev && (roles.length < prev.roles.length * 0.7 || channels.length < prev.channels.length * 0.7)) {
      console.warn('[backup] skipped: far fewer roles/channels than the last backup (possible nuke)');
      return { skipped: 'far fewer roles or channels than the last backup' };
    }
  }
  state.backupPrev = prev;
  state.backup = { at: Date.now(), by, roles, channels };
  save();
  return { roles: roles.length, channels: channels.length };
}

/* ================================================================== */
/* QUARANTINE + PUNISHMENT                                             */
/* ================================================================== */

// Removes every role the bot can remove and (role = true) gives QUARANTINE_ROLE_ID. Saved, so /security release puts them back.
async function quarantineMember(guild, userId, { reason, by = 'system', role = true } = {}) {
  const member = await fetchMember(guild, userId, true);
  if (!member) return { err: 'is not in the server' };
  if (member.id === guild.ownerId) return { err: 'is the server owner' };
  if (member.id === client.user.id) return { err: 'is this bot' };
  if (aboveMe(guild, member)) return { err: 'has a role above (or equal to) mine' };

  const top = myTop(guild);
  const qRole = role && C.quarantineRoleId ? guild.roles.cache.get(C.quarantineRoleId) : null;
  const removable = [];
  const keep = [];
  for (const r of member.roles.cache.values()) {
    if (r.id === guild.id || (qRole && r.id === qRole.id)) continue;
    if (r.managed || r.position >= top) keep.push(r.id);
    else removable.push(r.id);
  }
  // a bot's own role cannot be taken away, so its permissions are wiped instead
  if (member.user.bot) {
    for (const r of member.roles.cache.values()) {
      if (r.managed && canEditRole(guild, r) && r.permissions.bitfield !== 0n) {
        await r.setPermissions(0n, `LASRP Security: ${clean(reason, 300)}`).catch(() => {});
      }
    }
  }
  const next = [...keep];
  if (qRole && qRole.position < top) next.push(qRole.id);
  try {
    await member.roles.set(next, `LASRP Security: ${clean(reason, 400)}`);
  } catch (err) {
    return { err: `could not change their roles (${err.message})` };
  }
  const prev = state.quarantine[member.id];
  state.quarantine[member.id] = {
    roles: [...new Set([...(prev?.roles || []), ...removable])],
    by,
    reason: clean(reason, 300),
    at: prev?.at || Date.now(),
    withRole: Boolean(qRole),
  };
  save();
  return { ok: true, removed: removable.length, member };
}

async function releaseMember(guild, userId, by) {
  const q = state.quarantine[userId];
  if (!q) return { err: 'is not quarantined by this bot' };
  const member = await fetchMember(guild, userId, true);
  if (!member) {
    delete state.quarantine[userId];
    save();
    return { ok: true, left: true };
  }
  const top = myTop(guild);
  const back = q.roles.filter((id) => {
    const r = guild.roles.cache.get(mapRole(id));
    return r && !r.managed && r.position < top;
  });
  const now = member.roles.cache.filter((r) => r.id !== guild.id && r.id !== C.quarantineRoleId).map((r) => r.id);
  try {
    await member.roles.set([...new Set([...now, ...back.map(mapRole)])], `LASRP Security: released by ${by}`);
  } catch (err) {
    return { err: `could not restore their roles (${err.message})` };
  }
  delete state.quarantine[userId];
  save();
  return { ok: true, restored: back.length };
}

// Stops an attacker: the chosen punishment, then something stronger if that fails.
async function punish(guild, userId, reason) {
  const member = await fetchMember(guild, userId, true);
  const isBot = Boolean(member?.user.bot);
  const mode = isBot ? C.nuke.botPunishment : C.nuke.punishment;
  const chain = { quarantine: ['quarantine', 'kick', 'ban'], strip: ['strip', 'kick', 'ban'], kick: ['kick', 'ban'], ban: ['ban'] }[mode];
  const why = `LASRP Security: ${clean(reason, 400)}`;

  if (member && aboveMe(guild, member)) {
    return { ok: false, text: 'Could not punish them: their top role is above (or equal to) mine. Move my role to the top of the role list.' };
  }
  if (isBot && member) {
    for (const r of member.roles.cache.values()) {
      if (r.managed && canEditRole(guild, r)) await r.setPermissions(0n, why).catch(() => {});
    }
  }
  for (const step of chain) {
    try {
      if (step === 'quarantine' || step === 'strip') {
        if (!member) continue;
        const r = await quarantineMember(guild, userId, { reason, role: step === 'quarantine' });
        if (r.ok) return { ok: true, step, text: `${step === 'quarantine' ? 'Quarantined' : 'All roles removed'} (${plural(r.removed, 'role')} taken)` };
        continue;
      }
      if (step === 'kick') {
        if (!member || !member.kickable) continue;
        await member.kick(why);
        return { ok: true, step, text: 'Kicked' };
      }
      if (step === 'ban') {
        if (member && !member.bannable) continue;
        await guild.members.ban(userId, { reason: why, deleteMessageSeconds: 0 });
        return { ok: true, step, text: 'Banned' };
      }
    } catch (err) {
      console.error(`[punish] ${step} failed for ${userId}:`, err.message);
    }
  }
  return { ok: false, text: 'Could not punish them (missing permissions or role position). Act manually now.' };
}

// For chat filters / raids. Returns a short description of what happened.
async function applyAction(guild, member, action, reason, { timeoutMin = 10, deleteSeconds = 0 } = {}) {
  if (action === 'none') return 'Nothing';
  if (action === 'log') return 'Logged only';
  if (action === 'delete') return 'Message deleted';
  if (action === 'warn') return 'Warned';
  if (untouchable(guild, member)) return 'No punishment (protected member or above my role)';
  const why = `LASRP Security: ${clean(reason, 400)}`;
  try {
    if (action === 'timeout') {
      if (!member.moderatable) return 'Could not time out (missing permission)';
      await member.timeout(timeoutMin * 60_000, why);
      return `Timed out for ${plural(timeoutMin, 'minute')}`;
    }
    if (action === 'quarantine') {
      const r = await quarantineMember(guild, member.id, { reason });
      return r.ok ? `Quarantined (${plural(r.removed, 'role')} taken)` : `Quarantine failed: ${r.err}`;
    }
    if (action === 'kick') {
      await member.kick(why);
      return 'Kicked';
    }
    if (action === 'ban') {
      await guild.members.ban(member.id, { reason: why, deleteMessageSeconds: deleteSeconds });
      return 'Banned';
    }
  } catch (err) {
    return `Could not ${action} (${err.message})`;
  }
  return 'Nothing';
}

/* ================================================================== */
/* REBUILD + UNDO                                                      */
/* ================================================================== */

const REASON = 'LASRP Security: undoing a nuke';

async function reapplyOverwrites(guild, oldRoleId, newRoleId) {
  for (const b of state.backup?.channels || []) {
    const o = b.overwrites.find((x) => x.id === oldRoleId);
    if (!o) continue;
    const ch = guild.channels.cache.get(mapChannel(b.id));
    if (!ch || ch.permissionOverwrites?.cache.has(newRoleId)) continue;
    await client.rest
      .put(Routes.channelPermission(ch.id, newRoleId), { body: { type: OverwriteType.Role, allow: o.allow, deny: o.deny }, reason: REASON })
      .catch(() => {});
  }
}

function giveRoleBack(guild, roleId, memberIds) {
  (async () => {
    let n = 0;
    for (const id of memberIds.slice(0, 1000)) {
      const m = guild.members.cache.get(id);
      if (!m || m.roles.cache.has(roleId)) continue;
      if (state.quarantine[id]) continue; // never re-arm a quarantined attacker
      await m.roles.add(roleId, REASON).then(() => n++).catch(() => {});
    }
    console.log(`[restore] gave the rebuilt role ${roleId} back to ${n} member(s)`);
  })().catch(() => {});
}

async function recreateRole(guild, snap) {
  if (!snap || roleIdMap.has(snap.id) || guild.roles.cache.has(snap.id)) return null;
  const mine = guild.members.me.permissions.bitfield;
  const perms = BigInt(snap.permissions) & (guild.members.me.permissions.has(PermissionFlagsBits.Administrator) ? ~0n : mine);
  const role = await guild.roles.create({
    name: snap.name,
    color: snap.color || undefined,
    hoist: snap.hoist,
    mentionable: snap.mentionable,
    permissions: perms,
    reason: REASON,
  });
  roleIdMap.set(snap.id, role.id);
  const pos = Math.min(snap.position, myTop(guild) - 1);
  if (pos > 1) await role.setPosition(pos, { reason: REASON }).catch(() => {});
  await reapplyOverwrites(guild, snap.id, role.id);
  if (snap.members?.length) giveRoleBack(guild, role.id, snap.members);
  return role;
}

const REBUILDABLE = new Set([
  ChannelType.GuildText,
  ChannelType.GuildVoice,
  ChannelType.GuildCategory,
  ChannelType.GuildAnnouncement,
  ChannelType.GuildStageVoice,
  ChannelType.GuildForum,
]);

async function recreateChannel(guild, snap) {
  if (!snap || channelIdMap.has(snap.id) || guild.channels.cache.has(snap.id) || !REBUILDABLE.has(snap.type)) return null;
  const overwrites = snap.overwrites
    .map((o) => ({
      id: o.type === OverwriteType.Role ? mapRole(o.id) : o.id,
      type: o.type,
      allow: BigInt(o.allow),
      deny: BigInt(o.deny),
    }))
    .filter((o) => o.type === OverwriteType.Member || o.id === guild.id || guild.roles.cache.has(o.id));
  const parent = snap.parentId ? guild.channels.cache.get(mapChannel(snap.parentId)) : null;
  const voice = snap.type === ChannelType.GuildVoice || snap.type === ChannelType.GuildStageVoice;
  const opts = {
    name: snap.name,
    type: snap.type,
    parent: parent?.type === ChannelType.GuildCategory ? parent.id : null,
    topic: snap.topic || undefined,
    nsfw: snap.nsfw,
    rateLimitPerUser: snap.rateLimitPerUser || undefined,
    permissionOverwrites: overwrites,
    position: snap.position,
    reason: REASON,
  };
  if (voice) {
    if (snap.bitrate) opts.bitrate = Math.min(snap.bitrate, guild.maximumBitrate || 96_000);
    if (snap.userLimit) opts.userLimit = snap.userLimit;
  }
  let ch;
  try {
    ch = await guild.channels.create(opts);
  } catch {
    // simpler copy: announcement -> text, stage -> voice, no member overwrites, default bitrate
    const type =
      snap.type === ChannelType.GuildAnnouncement ? ChannelType.GuildText : snap.type === ChannelType.GuildStageVoice ? ChannelType.GuildVoice : snap.type;
    try {
      ch = await guild.channels.create({
        ...opts,
        type,
        bitrate: undefined,
        permissionOverwrites: overwrites.filter((o) => o.type === OverwriteType.Role),
      });
    } catch (err) {
      console.error(`[restore] could not rebuild #${snap.name}:`, err.message);
      return null;
    }
  }
  channelIdMap.set(snap.id, ch.id);
  // a rebuilt category takes back the channels that were in it
  if (snap.type === ChannelType.GuildCategory) {
    for (const b of state.backup?.channels || []) {
      if (b.parentId !== snap.id) continue;
      const child = guild.channels.cache.get(mapChannel(b.id));
      if (child && !child.parentId) await child.setParent(ch.id, { lockPermissions: false, reason: REASON }).catch(() => {});
    }
  }
  return ch;
}

const change = (rec, key) => rec.changes?.find((c) => c.key === key);

async function revertGuild(guild, rec) {
  const edit = {};
  const notes = [];
  const cdn = (kind, hash) => (hash ? `https://cdn.discordapp.com/${kind}/${guild.id}/${hash}.${hash.startsWith('a_') ? 'gif' : 'png'}?size=1024` : null);
  for (const c of rec.changes || []) {
    if (c.key === 'name') edit.name = c.old;
    else if (c.key === 'icon_hash') edit.icon = cdn('icons', c.old);
    else if (c.key === 'banner_hash') edit.banner = cdn('banners', c.old);
    else if (c.key === 'verification_level') edit.verificationLevel = c.old;
    else if (c.key === 'explicit_content_filter') edit.explicitContentFilter = c.old;
    else if (c.key === 'default_message_notifications') edit.defaultMessageNotifications = c.old;
    else if (c.key === 'system_channel_id') edit.systemChannel = c.old ?? null;
    else if (c.key === 'afk_channel_id') edit.afkChannel = c.old ?? null;
    else if (c.key === 'rules_channel_id') edit.rulesChannel = c.old ?? null;
    else if (c.key === 'description') edit.description = c.old ?? null;
    else if (c.key === 'vanity_url_code') notes.push(`The vanity link was changed from \`${clean(c.old, 30)}\` to \`${clean(c.new, 30)}\`. Bots cannot change it back, so the owner must do it in Server Settings.`);
  }
  if (!Object.keys(edit).length) return notes;
  try {
    await guild.edit({ ...edit, reason: REASON });
  } catch {
    delete edit.icon;
    delete edit.banner;
    if (Object.keys(edit).length) await guild.edit({ ...edit, reason: REASON }).catch(() => {});
    notes.push('The old server icon / banner could not be restored.');
  }
  return notes;
}

// Undoes ONE recorded action. Returns a short label for the summary (or null).
async function revert(guild, rec) {
  try {
    switch (rec.kind) {
      case 'channelDelete': {
        const snap = recent.channels.get(rec.targetId)?.snap || backupChannel(rec.targetId);
        return (await recreateChannel(guild, snap)) ? 'channels rebuilt' : null;
      }
      case 'channelCreate': {
        const ch = guild.channels.cache.get(rec.targetId);
        if (ch) await ch.delete(REASON);
        return ch ? 'channels they made deleted' : null;
      }
      case 'channelUpdate': {
        const ch = guild.channels.cache.get(rec.targetId);
        if (!ch) return null;
        if (rec.action === AuditLogEvent.ChannelUpdate) {
          const edit = {};
          for (const c of rec.changes || []) {
            if (c.key === 'name') edit.name = c.old;
            else if (c.key === 'topic') edit.topic = c.old ?? null;
            else if (c.key === 'nsfw') edit.nsfw = Boolean(c.old);
            else if (c.key === 'rate_limit_per_user') edit.rateLimitPerUser = c.old ?? 0;
          }
          if (!Object.keys(edit).length) return null;
          await ch.edit({ ...edit, reason: REASON });
          return 'channel edits undone';
        }
        const oid = rec.overwriteId;
        if (!oid) return null;
        if (rec.action === AuditLogEvent.ChannelOverwriteCreate) {
          await ch.permissionOverwrites.delete(oid, REASON);
          return 'channel permission changes undone';
        }
        const type = change(rec, 'type')?.old ?? (guild.roles.cache.has(oid) || oid === guild.id ? OverwriteType.Role : OverwriteType.Member);
        const allow = change(rec, 'allow')?.old;
        const deny = change(rec, 'deny')?.old;
        const cur = ch.permissionOverwrites.cache.get(oid);
        await client.rest.put(Routes.channelPermission(ch.id, oid), {
          body: { type, allow: String(allow ?? cur?.allow.bitfield ?? 0), deny: String(deny ?? cur?.deny.bitfield ?? 0) },
          reason: REASON,
        });
        return 'channel permission changes undone';
      }
      case 'roleDelete': {
        const snap = recent.roles.get(rec.targetId)?.snap || backupRole(rec.targetId);
        return (await recreateRole(guild, snap)) ? 'roles rebuilt' : null;
      }
      case 'roleCreate': {
        const r = guild.roles.cache.get(rec.targetId);
        if (r && r.editable) await r.delete(REASON);
        return r ? 'roles they made deleted' : null;
      }
      case 'rolePerms':
      case 'roleUpdate': {
        const r = guild.roles.cache.get(rec.targetId);
        if (!r) return null;
        if (rec.created) {
          if (r.editable) await r.delete(REASON);
          return 'dangerous roles deleted';
        }
        if (!canEditRole(guild, r)) return null;
        const edit = {};
        for (const c of rec.changes || []) {
          if (c.key === 'permissions') edit.permissions = BigInt(c.old ?? 0);
          else if (r.managed) continue; // a bot role: only its permissions can be changed
          else if (c.key === 'name') edit.name = c.old;
          else if (c.key === 'color') edit.color = c.old ?? 0;
          else if (c.key === 'hoist') edit.hoist = Boolean(c.old);
          else if (c.key === 'mentionable') edit.mentionable = Boolean(c.old);
        }
        if (!Object.keys(edit).length) return null;
        await r.edit({ ...edit, reason: REASON });
        return 'role edits undone';
      }
      case 'adminGrant': {
        const m = await fetchMember(guild, rec.targetId, true);
        if (!m) return null;
        const roles = rec.roles.filter((id) => m.roles.cache.has(id) && guild.roles.cache.get(id)?.position < myTop(guild));
        if (roles.length) await m.roles.remove(roles, REASON);
        return roles.length ? 'dangerous roles taken back' : null;
      }
      case 'derole': {
        const m = await fetchMember(guild, rec.targetId, true);
        if (!m || state.quarantine[m.id]) return null;
        const roles = rec.roles.map(mapRole).filter((id) => {
          const r = guild.roles.cache.get(id);
          return r && !r.managed && r.position < myTop(guild) && !m.roles.cache.has(id);
        });
        if (roles.length) await m.roles.add(roles, REASON);
        return roles.length ? 'roles given back' : null;
      }
      case 'ban':
        await guild.members.unban(rec.targetId, REASON);
        return 'members unbanned';
      case 'unban':
        await guild.members.ban(rec.targetId, { reason: `${REASON} (they were unbanned by the attacker)` });
        return 'bans put back';
      case 'timeout': {
        const m = await fetchMember(guild, rec.targetId);
        if (m?.isCommunicationDisabled()) await m.timeout(null, REASON);
        return m ? 'timeouts removed' : null;
      }
      case 'webhook':
        await client.deleteWebhook(rec.targetId, { reason: 'LASRP Security: webhook made by someone who is not trusted' });
        return 'webhooks deleted';
      case 'emoji': {
        if (rec.sticker) return null;
        const snap = recent.emojis.get(rec.targetId)?.snap || { id: rec.targetId, name: rec.name || 'restored', animated: false };
        await guild.emojis.create({
          attachment: `https://cdn.discordapp.com/emojis/${snap.id}.${snap.animated ? 'gif' : 'png'}`,
          name: snap.name,
          reason: REASON,
        });
        return 'emojis restored';
      }
      case 'server': {
        const notes = await revertGuild(guild, rec);
        rec.notes = notes;
        return 'server settings reverted';
      }
      case 'botAdd': {
        const bot = await fetchMember(guild, rec.targetId, true);
        if (!bot) return null;
        for (const r of bot.roles.cache.values()) if (r.managed && canEditRole(guild, r)) await r.setPermissions(0n, REASON).catch(() => {});
        if (C.nuke.botPunishment === 'ban') await guild.members.ban(rec.targetId, { reason: 'LASRP Security: bot added by someone who is not trusted' });
        else await bot.kick('LASRP Security: bot added by someone who is not trusted');
        return 'bots removed';
      }
      default:
        return null; // kicks, prunes, AutoMod and bulk deletes cannot be undone
    }
  } catch (err) {
    console.error(`[restore] could not undo ${rec.kind} (${rec.targetId}):`, err.message);
    return null;
  }
}

// Undoes a list of actions in a safe order: roles first, then categories, then channels, then the rest.
async function restoreRecords(guild, records) {
  const order = (r) =>
    r.kind === 'roleDelete'
      ? 0
      : r.kind === 'channelDelete'
        ? (recent.channels.get(r.targetId)?.snap || backupChannel(r.targetId))?.type === ChannelType.GuildCategory
          ? 1
          : 2
        : 3;
  const done = {};
  const notes = [];
  for (const rec of [...records].sort((a, b) => order(a) - order(b))) {
    const label = await revert(guild, rec);
    if (label) done[label] = (done[label] || 0) + 1;
    if (rec.notes) notes.push(...rec.notes);
  }
  return { done, notes };
}

const doneText = (done) =>
  Object.keys(done).length ? Object.entries(done).map(([k, n]) => `${n} ${k}`).join(' · ') : 'Nothing needed undoing';

/* ================================================================== */
/* ANTI-NUKE (live audit log)                                          */
/* ================================================================== */

const tracker = new Map(); // executorId -> [records in the window]
const neutralized = new Map(); // executorId -> until (their later actions are undone straight away)
const busy = new Set();
const limitOn = (kind) => (C.nuke.limits[kind]?.limit ?? -1) >= 0;

function classify(entry, guild) {
  const A = AuditLogEvent;
  const targetId = entry.targetId ?? entry.target?.id ?? null;
  const get = (key) => entry.changes?.find((c) => c.key === key);
  const base = { targetId, changes: entry.changes || [], action: entry.action };
  switch (entry.action) {
    case A.ChannelDelete:
      return { ...base, kind: 'channelDelete' };
    case A.ChannelCreate:
      return { ...base, kind: 'channelCreate' };
    case A.ChannelUpdate:
    case A.ChannelOverwriteCreate:
    case A.ChannelOverwriteUpdate:
    case A.ChannelOverwriteDelete:
      return { ...base, kind: 'channelUpdate', overwriteId: entry.extra?.id ?? get('id')?.old ?? get('id')?.new ?? null };
    case A.RoleDelete:
      return { ...base, kind: 'roleDelete' };
    case A.RoleCreate: {
      const p = get('permissions');
      if (p && BigInt(p.new ?? 0) & C.nuke.dangerousPerms) return { ...base, kind: 'rolePerms', created: true, instant: limitOn('rolePerms') };
      return { ...base, kind: 'roleCreate' };
    }
    case A.RoleUpdate: {
      const p = get('permissions');
      if (p) {
        const gained = BigInt(p.new ?? 0) & ~BigInt(p.old ?? 0);
        if (gained & C.nuke.dangerousPerms) return { ...base, kind: 'rolePerms', instant: limitOn('rolePerms') };
      }
      return { ...base, kind: 'roleUpdate' };
    }
    case A.MemberRoleUpdate: {
      const added = (get('$add')?.new || []).map((r) => r.id);
      const removed = (get('$remove')?.new || []).map((r) => r.id);
      const dangerous = added.filter((id) => {
        const r = guild.roles.cache.get(id);
        return r && r.permissions.bitfield & C.nuke.grantPerms;
      });
      if (dangerous.length) return { ...base, kind: 'adminGrant', roles: dangerous, instant: limitOn('adminGrant') };
      if (removed.length) return { ...base, kind: 'derole', roles: removed };
      return null;
    }
    case A.MemberBanAdd:
      return { ...base, kind: 'ban' };
    case A.MemberBanRemove:
      return { ...base, kind: 'unban' };
    case A.MemberKick:
      return { ...base, kind: 'kick' };
    case A.MemberPrune:
      return { ...base, kind: 'prune' };
    case A.MemberUpdate:
      return get('communication_disabled_until')?.new ? { ...base, kind: 'timeout' } : null;
    case A.BotAdd:
      if (C.nuke.allowedBots.has(targetId)) return null;
      return { ...base, kind: 'botAdd', instant: C.nuke.antiBotAdd };
    case A.WebhookCreate:
      return { ...base, kind: 'webhook', instant: C.nuke.webhookProtection };
    case A.EmojiDelete:
      return { ...base, kind: 'emoji', name: get('name')?.old };
    case A.StickerDelete:
      return { ...base, kind: 'emoji', sticker: true };
    case A.GuildUpdate:
      return { ...base, kind: 'server', instant: C.nuke.protectServer };
    case A.AutoModerationRuleDelete:
    case A.AutoModerationRuleUpdate:
      return { ...base, kind: 'automod' };
    case A.MessageBulkDelete:
      return { ...base, kind: 'bulkDelete' };
    default:
      return null;
  }
}

function track(executorId, rec) {
  const now = Date.now();
  const fresh = (tracker.get(executorId) || []).filter((r) => now - r.at < C.nuke.windowMs);
  fresh.push({ ...rec, at: now });
  tracker.set(executorId, fresh);
  return fresh.filter((r) => r.kind === rec.kind).length;
}

// Actions done through a moderation bot (e.g. LASRP Management's /ban) are counted against the
// staff member named at the start of the audit reason ("username: reason").
function realExecutor(entry, guild) {
  const id = entry.executorId;
  if (!C.moderationBots.has(id)) return id;
  if (![AuditLogEvent.MemberBanAdd, AuditLogEvent.MemberKick, AuditLogEvent.MemberUpdate].includes(entry.action)) return id;
  const tag = /^([^\s:]{2,40}):\s/.exec(entry.reason || '')?.[1]?.toLowerCase();
  if (!tag) return id;
  const m = guild.members.cache.find((x) => x.user.tag.toLowerCase() === tag || x.user.username.toLowerCase() === tag);
  return m ? m.id : id;
}

client.on('guildAuditLogEntryCreate', async (entry, guild) => {
  try {
    if (guild.id !== C.guildId || !C.nuke.enabled) return;
    let execId = entry.executorId;
    if (!execId || execId === client.user.id) return;
    execId = realExecutor(entry, guild);
    if (isTrusted(execId) || (C.moderationBots.has(execId) && execId === entry.executorId)) return;

    const rec = classify(entry, guild);
    if (!rec) return;

    // dangerous single actions are undone straight away, even below the limit
    if (rec.instant) {
      const label = await revert(guild, rec);
      rec.reverted = true;
      if (label && !neutralized.has(execId)) {
        await secLog([
          card(
            'Blocked',
            [
              `> **Who:** ${who(execId)}`,
              `> **What:** ${capFirst(C.nuke.limits[rec.kind]?.label || rec.kind)}`,
              `> **Done:** ${capFirst(label)}`,
              ...(rec.notes || []).map((n) => `> ${n}`),
            ],
            COLORS.orange,
          ),
        ]);
      }
    }

    // already stopped: undo whatever else comes through
    if ((neutralized.get(execId) || 0) > Date.now()) {
      if (C.nuke.autoRestore && !rec.reverted) {
        await sleep(1500);
        await revert(guild, rec);
      }
      return;
    }

    const lim = C.nuke.limits[rec.kind];
    if (!lim || lim.limit < 0) return;
    const count = track(execId, rec);
    if (count > lim.limit) await trigger(guild, execId, rec, count);
  } catch (err) {
    console.error('[antinuke]', err);
  }
});

async function trigger(guild, execId, rec, count) {
  if (busy.has(execId)) return;
  busy.add(execId);
  neutralized.set(execId, Date.now() + 15 * 60_000);
  try {
    const lim = C.nuke.limits[rec.kind];
    const records = (tracker.get(execId) || []).slice();
    const member = await fetchMember(guild, execId, true);
    const secs = Math.round(C.nuke.windowMs / 1000);
    const reason = `anti-nuke: ${lim.label} (${count} in ${secs}s, limit ${lim.limit})`;

    const pun = await punish(guild, execId, reason);
    if (C.nuke.autoPanic) await panicOn(guild, 'system', 'Automatic: the anti-nuke was triggered').catch((e) => console.error('[auto panic]', e.message));

    const byKind = {};
    for (const r of records) byKind[r.kind] = (byKind[r.kind] || 0) + 1;
    const activity = Object.entries(byKind)
      .map(([k, n]) => `${n} ${C.nuke.limits[k]?.label || k}`)
      .join(' · ');

    addIncident('nuke', 'Anti-Nuke Triggered', execId, `${capFirst(reason)}. ${pun.text}`);
    console.warn(`[antinuke] ${execId} ${reason} -> ${pun.text}`);
    await secLog(
      [
        card(
          'Anti-Nuke Triggered',
          [
            `> **Who:** ${who(execId)}${member?.user.bot ? ' *(bot)*' : ''}`,
            `> **Trigger:** ${capFirst(lim.label)}: ${count} in ${secs} seconds (limit ${lim.limit})`,
            `> **Everything they did:** ${activity}`,
            `> **Action:** ${pun.text}`,
            C.nuke.autoRestore ? '> **Restore:** undoing their changes now...' : '> **Restore:** off (AUTO_RESTORE=false)',
            C.nuke.autoPanic ? '> **Panic mode:** turned on automatically. Use `/security panic off` once it is safe.' : null,
          ],
          COLORS.dark,
        ),
      ],
      { ping: true, critical: true },
    );

    if (C.nuke.autoRestore) {
      await sleep(1500); // let the delete events arrive so the snapshots exist
      const { done, notes } = await restoreRecords(guild, records.filter((r) => !r.reverted));
      await secLog([
        card(
          'Restore Complete',
          [
            `> **Attacker:** ${who(execId)}`,
            `> **Undone:** ${doneText(done)}`,
            ...notes.map((n) => `> ${n}`),
            '-# Messages inside deleted channels, kicks and prunes cannot be undone by any bot.',
          ],
          COLORS.green,
        ),
      ]);
    }
    tracker.delete(execId);
  } catch (err) {
    console.error('[antinuke trigger]', err);
  } finally {
    busy.delete(execId);
  }
}

/* ================================================================== */
/* LOCKDOWN · PANIC · RAID MODE                                        */
/* ================================================================== */

// Pause invites / DMs (Discord "incident actions", max 24h). Falls back to the older "pause invites".
async function setIncidentActions(guild, { invites, dms }) {
  const body = {};
  if (invites !== undefined) body.invites_disabled_until = invites ? invites.toISOString() : null;
  if (dms !== undefined) body.dms_disabled_until = dms ? dms.toISOString() : null;
  try {
    await client.rest.put(`/guilds/${guild.id}/incident-actions`, { body });
    return true;
  } catch (err) {
    if (invites !== undefined && typeof guild.disableInvites === 'function') {
      try {
        await guild.disableInvites(Boolean(invites));
        return true;
      } catch {
        /* fall through */
      }
    }
    console.error('[incident actions]', err.message);
    return false;
  }
}
const in24h = () => new Date(Date.now() + 24 * 3_600_000 - 60_000);

const LOCKABLE = new Set([
  ChannelType.GuildText,
  ChannelType.GuildAnnouncement,
  ChannelType.GuildForum,
  ChannelType.GuildVoice,
  ChannelType.GuildStageVoice,
]);

async function lockdownOn(guild, by, reason) {
  if (state.lockdown?.active) return { already: true };
  state.lockdown = { active: true, at: Date.now(), by, reason, channels: {} };
  save();
  const everyone = guild.roles.everyone;
  let n = 0;
  for (const ch of guild.channels.cache.values()) {
    if (!LOCKABLE.has(ch.type)) continue;
    if (C.lockIgnore.includes(ch.id) || (ch.parentId && C.lockIgnore.includes(ch.parentId))) continue;
    if (!ch.permissionsFor(everyone)?.has(PermissionFlagsBits.ViewChannel)) continue; // already private
    const ow = ch.permissionOverwrites.cache.get(everyone.id);
    state.lockdown.channels[ch.id] = ow ? { allow: ow.allow.bitfield.toString(), deny: ow.deny.bitfield.toString() } : null;
    try {
      await ch.permissionOverwrites.edit(
        everyone,
        { SendMessages: false, SendMessagesInThreads: false, CreatePublicThreads: false, CreatePrivateThreads: false, AddReactions: false },
        { reason: `LASRP Security lockdown: ${clean(reason, 300)}` },
      );
      n++;
    } catch {
      delete state.lockdown.channels[ch.id];
    }
    if (n % 10 === 0) save();
  }
  save();
  return { n };
}

async function lockdownOff(guild) {
  const L = state.lockdown;
  if (!L?.active) return { notActive: true };
  const everyone = guild.roles.everyone;
  let n = 0;
  for (const [id, saved] of Object.entries(L.channels || {})) {
    const ch = guild.channels.cache.get(id);
    if (!ch) continue;
    try {
      if (saved) {
        await client.rest.put(Routes.channelPermission(ch.id, everyone.id), {
          body: { type: OverwriteType.Role, allow: saved.allow, deny: saved.deny },
          reason: 'LASRP Security: lockdown lifted',
        });
      } else {
        await ch.permissionOverwrites.edit(
          everyone,
          { SendMessages: null, SendMessagesInThreads: null, CreatePublicThreads: null, CreatePrivateThreads: null, AddReactions: null },
          { reason: 'LASRP Security: lockdown lifted' },
        );
      }
      n++;
    } catch (err) {
      console.error(`[unlock] #${ch.name}:`, err.message);
    }
  }
  state.lockdown = null;
  save();
  return { n };
}

async function panicOn(guild, by, reason) {
  if (state.panic?.active) return { already: true };
  state.panic = { active: true, at: Date.now(), by, reason, roles: {}, locked: false, paused: false };
  save();
  const top = myTop(guild);
  const myRoleIds = new Set(guild.members.me.roles.cache.keys());
  let stripped = 0;
  for (const r of guild.roles.cache.values()) {
    if (myRoleIds.has(r.id) || r.position >= top) continue;
    if (!(r.permissions.bitfield & C.panic.perms)) continue;
    state.panic.roles[r.id] = r.permissions.bitfield.toString();
    try {
      await r.setPermissions(r.permissions.bitfield & ~C.panic.perms, `LASRP Security panic: ${clean(reason, 300)}`);
      stripped++;
    } catch {
      delete state.panic.roles[r.id];
    }
  }
  save();
  let locked = 0;
  if (C.panic.lockChannels) {
    const l = await lockdownOn(guild, by, reason);
    state.panic.locked = !l.already;
    locked = l.n || 0;
  }
  if (C.panic.pauseInvites) state.panic.paused = await setIncidentActions(guild, { invites: in24h(), dms: in24h() });
  save();
  addIncident('panic', 'Panic Mode On', by === 'system' ? null : by, clean(reason, 200));
  await secLog(
    [
      card(
        'Panic Mode On',
        [
          `> **By:** ${by === 'system' ? 'System (automatic)' : who(by)}`,
          `> **Reason:** ${clean(reason, 300) || 'None given'}`,
          `> **Roles stripped of dangerous permissions:** ${stripped}`,
          C.panic.lockChannels ? `> **Channels locked:** ${locked}` : null,
          state.panic.paused ? '> **Invites and DMs:** paused' : null,
          '-# Turn it off with `/security panic off` or `!unpanic`. Everything is put back exactly as it was.',
        ],
        COLORS.dark,
      ),
    ],
    { ping: true, critical: true },
  );
  return { stripped, locked };
}

async function panicOff(guild, by) {
  const P = state.panic;
  if (!P?.active) return { notActive: true };
  let restored = 0;
  for (const [id, perms] of Object.entries(P.roles || {})) {
    const r = guild.roles.cache.get(id);
    if (!canEditRole(guild, r)) continue;
    await r
      .setPermissions(BigInt(perms), 'LASRP Security: panic mode off')
      .then(() => restored++)
      .catch(() => {});
  }
  if (P.locked) await lockdownOff(guild);
  if (P.paused && !state.raid?.active) await setIncidentActions(guild, { invites: null, dms: null });
  state.panic = null;
  save();
  await secLog([card('Panic Mode Off', [`> **By:** ${who(by)}`, `> **Roles given their permissions back:** ${restored}`], COLORS.green)], {
    critical: true,
  });
  return { restored };
}

const VERIFY_LEVEL = {
  medium: GuildVerificationLevel.Medium,
  high: GuildVerificationLevel.High,
  very_high: GuildVerificationLevel.VeryHigh,
};

async function raidOn(guild, by, why) {
  if (state.raid?.active) {
    state.raid.lastWave = Date.now();
    save();
    return { already: true };
  }
  state.raid = { active: true, since: Date.now(), lastWave: Date.now(), by, auto: by === 'system', prevVerification: null, paused: false };
  save();
  const target = VERIFY_LEVEL[C.raid.verification];
  if (C.raid.raiseVerification && guild.verificationLevel < target) {
    state.raid.prevVerification = guild.verificationLevel;
    await guild.setVerificationLevel(target, 'LASRP Security: raid mode').catch((e) => {
      state.raid.prevVerification = null;
      console.error('[raid] verification:', e.message);
    });
  }
  if (C.raid.pauseInvites || C.raid.pauseDms) {
    state.raid.paused = await setIncidentActions(guild, {
      invites: C.raid.pauseInvites ? in24h() : undefined,
      dms: C.raid.pauseDms ? in24h() : undefined,
    });
  }
  save();
  addIncident('raid', 'Raid Mode On', by === 'system' ? null : by, why);
  await secLog(
    [
      card(
        'Raid Mode On',
        [
          `> **Why:** ${clean(why, 300)}`,
          `> **New joiners:** ${C.raid.action === 'none' ? 'nothing happens' : C.raid.action}`,
          state.raid.prevVerification !== null ? `> **Verification level:** raised to ${C.raid.verification.replace('_', ' ')}` : null,
          state.raid.paused ? '> **Invites / DMs:** paused' : null,
          state.raid.auto
            ? `-# Turns itself off after ${plural(C.raid.minutes, 'minute')} without another join wave, or use \`/security raidmode off\`.`
            : '-# Turn it off with `/security raidmode off`.',
        ],
        COLORS.red,
      ),
    ],
    { ping: true, critical: true },
  );
  return { ok: true };
}

async function raidOff(guild, by) {
  const R = state.raid;
  if (!R?.active) return { notActive: true };
  if (R.prevVerification !== null && guild.verificationLevel === VERIFY_LEVEL[C.raid.verification]) {
    await guild.setVerificationLevel(R.prevVerification, 'LASRP Security: raid mode off').catch(() => {});
  }
  if (R.paused && !state.panic?.active) await setIncidentActions(guild, { invites: null, dms: null });
  state.raid = null;
  save();
  await secLog([card('Raid Mode Off', [`> **By:** ${by === 'system' ? 'System (the raid calmed down)' : who(by)}`], COLORS.green)]);
  return { ok: true };
}

/* ================================================================== */
/* ANTI-RAID (joins)                                                   */
/* ================================================================== */

const joinLog = []; // { id, at }

async function raidAction(guild, member) {
  if (C.raid.action === 'kick' || C.raid.action === 'ban') {
    await dmComponents(member.id, [card('Could not join right now', `> ${clean(C.raid.dmText, 500)}`, COLORS.orange)]);
  }
  return applyAction(guild, member, C.raid.action, 'raid protection', { timeoutMin: 60 });
}

client.on('guildMemberAdd', async (member) => {
  try {
    if (member.guild.id !== C.guildId) return;
    const guild = member.guild;

    // someone still quarantined rejoined: strip whatever join roles other bots gave them
    if (state.quarantine[member.id]) {
      await sleep(2500);
      const top = myTop(guild);
      const keep = member.roles.cache.filter((r) => r.id !== guild.id && (r.managed || r.position >= top)).map((r) => r.id);
      if (C.quarantineRoleId && state.quarantine[member.id].withRole !== false) keep.push(C.quarantineRoleId);
      await member.roles.set(keep, 'LASRP Security: still quarantined').catch(() => {});
      await secLog([card('Quarantined Member Rejoined', [`> **Member:** ${who(member.id)}`, '> They were put straight back into quarantine.'], COLORS.orange)]);
      return;
    }

    if (member.user.bot) return; // bots are handled by the audit log (ANTI_BOT_ADD)
    await checkName(member);
    if (!C.raid.enabled) return;

    const now = Date.now();
    joinLog.push({ id: member.id, at: now });
    while (joinLog.length && now - joinLog[0].at > C.raid.seconds * 1000) joinLog.shift();

    if (state.raid?.active) {
      if (joinLog.length >= C.raid.joins) state.raid.lastWave = now;
      if (C.raid.action !== 'none') await raidAction(guild, member);
      return;
    }

    if (joinLog.length >= C.raid.joins) {
      await raidOn(guild, 'system', `${joinLog.length} members joined in ${C.raid.seconds} seconds`);
      if (C.raid.action !== 'none' && C.raid.action !== 'log') {
        let n = 0;
        for (const j of [...joinLog]) {
          const m = guild.members.cache.get(j.id);
          if (m) {
            await raidAction(guild, m);
            n++;
          }
        }
        await secLog([card('Raid Wave Handled', `> Applied **${C.raid.action}** to ${plural(n, 'member')} from the join wave.`, COLORS.red)]);
      }
      return;
    }

    // very new accounts
    const ageDays = (now - member.user.createdTimestamp) / 86_400_000;
    if (C.raid.minAgeDays && ageDays < C.raid.minAgeDays && C.raid.youngAction !== 'none') {
      const result = C.raid.youngAction === 'log' ? 'Logged only' : await applyAction(guild, member, C.raid.youngAction, `account younger than ${C.raid.minAgeDays} days`, { timeoutMin: 60 });
      await secLog([
        card(
          'New Account Joined',
          [
            `> **Member:** ${who(member.id)}`,
            `> **Account created:** <t:${unix(member.user.createdTimestamp)}:R>`,
            member.user.avatar ? null : '> **No profile picture**',
            `> **Action:** ${result}`,
          ],
          COLORS.yellow,
        ),
      ]);
    }
  } catch (err) {
    console.error('[join]', err.message);
  }
});

/* ================================================================== */
/* ANTI-DOXX DETECTION                                                 */
/* ================================================================== */

const ZERO_WIDTH = /[\u200B-\u200F\u2060-\u2064\uFEFF\u00AD]/g;
const normalize = (s) => String(s ?? '').normalize('NFKC').replace(ZERO_WIDTH, '');
const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const LEET = { 0: 'o', 1: 'i', 3: 'e', 4: 'a', 5: 's', 7: 't', '@': 'a', $: 's' };
const squash = (s) =>
  String(s)
    .toLowerCase()
    .replace(/[0134578@$]/g, (c) => LEET[c] || c)
    .replace(/[^a-z0-9]/g, '');

const RE = {
  ssnSep: /(?<!\d)(?!000|666|9\d\d)\d{3}[-\s.](?!00)\d{2}[-\s.](?!0000)\d{4}(?!\d)/g,
  ssnPlain: /(?<!\d)(?!000|666|9\d\d)\d{3}(?!00)\d{2}(?!0000)\d{4}(?!\d)/g,
  ssnWord: /\b(?:ssn|social\s*security|social\s*sec(?:urity)?\s*(?:number|#|no)?)\b/i,
  cardSep: /(?<!\d)(?:\d{4}[ -]){3}\d{1,4}(?!\d)|(?<!\d)\d{4}[ -]\d{6}[ -]\d{5}(?!\d)/g,
  cardPlain: /(?<!\d)\d{15,16}(?!\d)/g,
  phoneNA: /(?<![\w+])(?:\+?1[\s.-]?)?(?:\(\d{3}\)\s?|\d{3}[\s.-])\d{3}[\s.-]\d{4}(?!\w)/g,
  phoneIntl: /(?<![\w+])\+\d{1,3}[\s.-]?(?:\(?\d{1,4}\)?[\s.-]?){2,4}\d{2,4}(?!\w)/g,
  ipv4: /(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?!\w|\.\d)/g,
  email: /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,24}\b/gi,
  coords: /(?<![\d.])-?\d{1,2}\.\d{4,}\s*,\s*-?\d{1,3}\.\d{4,}(?![\d.])/g,
  address:
    /(?<!\w)\d{1,6}[a-z]?\s+(?:(?:n|s|e|w|north|south|east|west)\.?\s+)?(?:[a-z0-9'.-]+\s+){0,3}?(?:street|st|avenue|ave|road|rd|boulevard|blvd|lane|ln|drive|dr|court|ct|circle|cir|way|place|pl|terrace|ter|parkway|pkwy|highway|hwy|trail|trl|square|sq|crescent|cres|close|grove|gardens|loop|pike|alley|path|point|plaza|plz|walk|heights|hts)\b\.?/gi,
  zip: /\b\d{5}(?:-\d{4})?\b/,
  ukPostcode: /\b[A-Z]{1,2}\d[A-Z\d]?\s*\d[A-Z]{2}\b/,
  stateAbbr: /\b(?:AL|AK|AZ|AR|CA|CO|CT|DE|FL|GA|HI|ID|IL|IN|IA|KS|KY|LA|ME|MD|MA|MI|MN|MS|MO|MT|NE|NV|NH|NJ|NM|NY|NC|ND|OH|OK|OR|PA|RI|SC|SD|TN|TX|UT|VT|VA|WA|WV|WI|WY|DC)\b/,
  stateName:
    /\b(?:alabama|alaska|arizona|arkansas|california|colorado|connecticut|delaware|florida|georgia|hawaii|idaho|illinois|indiana|iowa|kansas|kentucky|louisiana|maine|maryland|massachusetts|michigan|minnesota|mississippi|missouri|montana|nebraska|nevada|new hampshire|new jersey|new mexico|new york|north carolina|north dakota|ohio|oklahoma|oregon|pennsylvania|rhode island|south carolina|south dakota|tennessee|texas|utah|vermont|virginia|washington|west virginia|wisconsin|wyoming)\b/i,
};

// words around personal info that show it is being shared about someone
const DOX_CONTEXT =
  /\b(?:d[o0]x+(?:ed|ing)?|address|addy|lives?\s+(?:at|on)|house\s+is|home\s+is|ip\s*(?:is|address|addr)|phone\s*(?:number|#|no)?\s*(?:is|:)|number\s+is|real\s+name|irl\s+name|school\s+is|goes\s+to\s+school|leak(?:ed|ing|s)?|exposed?|face\s*reveal|here(?:'s|\s+is)\s+(?:his|her|their|your|ur))\b/i;
// threats of doxxing / swatting (flagged even with no info attached)
const DOX_THREAT =
  /\b(?:i(?:'?ll|\s+will|\s+am\s+(?:going|gonna)\s+to|\s*'?m\s+(?:gonna|going\s+to)|\s+gonna)\s+d[o0]x+|gonna\s+d[o0]x+|get(?:ting)?\s+(?:you|u|him|her|them)\s+(?:d[o0]x+ed|swatted)|swat(?:ting|ted)?\s+(?:you|u|him|her|them)|i\s+know\s+where\s+(?:you|u|he|she|they)\s+lives?|i\s+(?:have|got|found)\s+(?:your|ur|his|her|their)\s+(?:ip|address|addy|location|info|dox+|face|real\s+name)|(?:leak|post|drop|expose)(?:ing)?\s+(?:your|ur|his|her|their)\s+(?:ip|address|addy|face|info|location|dox+|real\s+name)|ip\s*grab(?:bed|ber|bing)?|grabify)\b/i;

// IP loggers: clicking these gives your IP (and rough home location) to whoever sent the link
const IP_LOGGERS = [
  'grabify.link', 'grabify.org', 'iplogger.org', 'iplogger.com', 'iplogger.ru', 'iplogger.co', 'iplogger.info', 'iplogger.cn',
  '2no.co', 'yip.su', 'iplis.ru', 'ezstat.ru', 'ipgrabber.ru', 'ipgraber.ru', 'blasze.com', 'blasze.tk', 'ps3cfw.com',
  'bmwforum.co', 'leancoding.co', 'spottyfly.com', 'stopify.co', 'xn--yutube-iqc.com', 'yoütu.be', 'freegiftcards.co',
  'joinmy.site', 'curiouscat.club', 'catsnthings.fun', 'catsnthing.com', 'fortnitechat.site', 'fortnight.space',
  'gamingfun.me', 'headshot.monster', 'screenshare.host', 'shrekis.life', 'quickmessage.us', 'youshouldclick.us',
  'partpicker.shop', 'sportshub.bar', 'locations.quest', 'lovebird.guru', 'trulove.guru', 'dateing.club', 'otherhalf.life',
  'datasig.io', 'datauth.io', 'imageshare.best', 'screensnaps.top', 'myprivate.pics', 'noodshare.com', 'canarytokens.com',
  'iplogger.link', 'ipgrab.org', 'grabify.icu', 'webresolver.nl',
];
const SHORTENERS = [
  'bit.ly', 'tinyurl.com', 'goo.gl', 'ow.ly', 'is.gd', 'v.gd', 'cutt.ly', 'rebrand.ly', 'shorturl.at', 'tiny.cc', 'rb.gy',
  'buff.ly', 'adf.ly', 'bl.ink', 't.ly', 's.id', 'shorte.st', 'urlz.fr', 'clck.ru', 'qr.ae', 'tny.im', 'u.to', 'x.gd',
  'shrtco.de', 'linktr.ee', 'surl.li', 'gg.gg', 'lnkd.in', 'trib.al', 'soo.gd', 'ouo.io',
];
const SAFE_DOMAINS = [
  'discord.com', 'discord.gg', 'discordapp.com', 'discordapp.net', 'discord.media', 'discordstatus.com', 'discord.new',
  'dis.gd', 'discord.dev', 'discord.gift', 'discordcdn.com', 'roblox.com', 'rbxcdn.com', 'policeroleplay.community',
  'steamcommunity.com', 'steampowered.com', 'youtube.com', 'youtu.be', 'twitch.tv', 'tenor.com', 'giphy.com', 'imgur.com',
  'medal.tv', 'github.com', 'fandom.com', 'wikipedia.org', 'reddit.com', 'x.com', 'twitter.com', 'tiktok.com',
  'instagram.com', 'google.com', 'gyazo.com', 'streamable.com', 'spotify.com', 'top.gg',
];
const BAD_EXT = new Set([
  'exe', 'scr', 'bat', 'cmd', 'com', 'msi', 'msix', 'vbs', 'vbe', 'js', 'jse', 'jar', 'ps1', 'psm1', 'dll', 'apk', 'hta',
  'lnk', 'reg', 'cpl', 'wsf', 'pif', 'iso', 'img', 'vhd', 'appx', 'gadget', 'sys', 'drv',
]);

const URL_RE = /\b(?:https?:\/\/|www\.)?((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,24}|xn--[a-z0-9-]{2,59}))(?::\d{2,5})?(?:[/?#][^\s<>()]*)?/gi;
const INVITE_RE = /(?:https?:\/\/)?(?:www\.)?(?:discord(?:app)?\.(?:gg|io|me|li)|discord(?:app)?\.com\/invite|dsc\.gg|invite\.gg)\/([a-z0-9-]{2,32})/gi;
const BAIT = /\b(?:free\s*nitro|nitro\s*(?:for\s*)?free|discord\s*nitro\s*(?:gift|giveaway)|steam\s*gift|free\s*robux|robux\s*generator|airdrop|claim\s*(?:your|ur)\s*(?:gift|nitro|reward))\b/i;
const BAIT_HOST = /(?:nitro|gift|free|airdrop|promo|claim|reward|verify|login|auth|giveaway|bonus|robux|skins?|trade|drop)/;

const hostIs = (host, domain) => host === domain || host.endsWith(`.${domain}`);
const hostsIn = (low) => [...low.matchAll(URL_RE)].map((m) => m[1].replace(/\.$/, ''));
const isSafeHost = (h) => SAFE_DOMAINS.some((d) => hostIs(h, d)) || C.filters.allowedDomains.some((d) => hostIs(h, d));

// Brand look-alikes. The real brand name is removed first, so "discordjs.guide" is fine
// but "dlscord-nitro.com" and "steamcommunlty.com" are caught.
const BRANDS = [
  { word: /discord/, real: /discord(?:app)?/g, typo: /d[il1|!][s5$]c[o0]r[dcl]|disc[o0]rd|dlscord|discorcl|discrod|dicsord|d1scord/ },
  { word: /steam/, real: /steamcommunity|steampowered|steamstatic/g, typo: /st[e3][a4]?m[ck][o0]m+[uv]n|st[e3][a4]?mp[o0]wer|stearn|stem[ck]ommun/ },
  { word: /roblox/, real: /roblox/g, typo: /r[o0]b[l1i][o0]x|rob[l1]ox|roblx|r0blox|robiox|rblx-/ },
];
function isPhishingHost(h) {
  if (isSafeHost(h)) return false;
  for (const b of BRANDS) {
    if (b.typo.test(h.replace(b.real, ''))) return true; // misspelled brand
    if (b.word.test(h) && (BAIT_HOST.test(h) || /\.(?:com|net|org)\.[a-z]{2,}$/.test(h) || /(?:^|\.)(?:www|web|login|auth|secure)-/.test(h))) return true;
  }
  return false;
}

function ipLoggerIn(low) {
  const hosts = hostsIn(low);
  if (hosts.some((h) => IP_LOGGERS.some((d) => hostIs(h, d)))) return true;
  // "grabify . link", "grabify[.]link", "grabify dot link"
  const joined = low.replace(/\s*(?:\[\.\]|\(\.\)|\[dot\]|\(dot\)|\{dot\}|\sdot\s)\s*/g, '.').replace(/\s+/g, '');
  return IP_LOGGERS.some((d) => joined.includes(d));
}

function luhn(d) {
  let sum = 0;
  let alt = false;
  for (let i = d.length - 1; i >= 0; i--) {
    let n = d.charCodeAt(i) - 48;
    if (alt) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alt = !alt;
  }
  return sum % 10 === 0;
}
const cardShape = (d) =>
  /^4/.test(d)
    ? [13, 16, 19].includes(d.length)
    : /^(?:5[1-5]|2[2-7])/.test(d)
      ? d.length === 16
      : /^3[47]/.test(d)
        ? d.length === 15
        : /^6(?:011|5)/.test(d)
          ? d.length === 16
          : false;
function findCard(t) {
  for (const m of t.matchAll(RE.cardSep)) {
    const d = m[0].replace(/\D/g, '');
    if (cardShape(d) && luhn(d)) return true;
  }
  for (const m of t.matchAll(RE.cardPlain)) if (cardShape(m[0]) && luhn(m[0])) return true;
  return false;
}

function findPhone(t) {
  for (const m of t.matchAll(RE.phoneNA)) {
    const d = m[0].replace(/\D/g, '');
    const ten = d.length === 11 && d.startsWith('1') ? d.slice(1) : d;
    if (ten.length === 10 && /^[2-9]\d{2}[2-9]/.test(ten)) return true;
  }
  for (const m of t.matchAll(RE.phoneIntl)) {
    const n = m[0].replace(/\D/g, '').length;
    if (n >= 8 && n <= 15) return true;
  }
  return false;
}

const PUBLIC_DNS = new Set(['1.1.1.1', '1.0.0.1', '8.8.8.8', '8.8.4.4', '9.9.9.9', '208.67.222.222']);
function findIp(t) {
  for (const m of t.matchAll(RE.ipv4)) {
    const before = t.slice(Math.max(0, m.index - 9), m.index).toLowerCase();
    if (/(?:v|ver|version)\s*$/.test(before)) continue;
    const o = m[0].split('.').map(Number);
    if (o[0] === 0 || o[0] === 10 || o[0] === 127 || o[0] >= 224) continue;
    if ((o[0] === 192 && o[1] === 168) || (o[0] === 172 && o[1] >= 16 && o[1] <= 31) || (o[0] === 169 && o[1] === 254)) continue;
    if (o[0] === 100 && o[1] >= 64 && o[1] <= 127) continue;
    if (PUBLIC_DNS.has(m[0])) continue;
    return true;
  }
  return false;
}

// a street address followed by a ZIP / state / postcode = full address. A bare street address only counts next to dox words.
function findAddress(t, ctx) {
  let found = null;
  for (const m of t.matchAll(RE.address)) {
    const after = t.slice(m.index + m[0].length, m.index + m[0].length + 80);
    const full = RE.zip.test(after) || RE.stateAbbr.test(after) || RE.stateName.test(after) || RE.ukPostcode.test(after.toUpperCase());
    if (full) return ctx ? 'high' : 'medium';
    if (ctx) found = 'medium';
  }
  return found;
}

const TERM_TESTS = C.doxx.terms.map((t) => ({
  re: new RegExp(`(?<![\\p{L}\\p{N}])${escapeRe(t)}(?![\\p{L}\\p{N}])`, 'iu'),
  sq: squash(t),
}));
function termHit(t) {
  if (!TERM_TESTS.length) return false;
  const sq = squash(t);
  return TERM_TESTS.some((x) => x.re.test(t) || (x.sq.length >= 5 && sq.includes(x.sq)));
}

const LABELS = {
  iplogger: 'IP-logger link',
  terms: 'Protected personal info',
  ssn: 'Social Security number',
  card: 'Payment card number',
  phone: 'Phone number',
  ip: 'IP address',
  address: 'Home address',
  coords: 'GPS coordinates',
  email: 'Email address',
  threat: 'Doxxing / swatting threat',
};
const SEV = { threat: 0, low: 1, medium: 2, high: 3 };

// Returns null, or { hits: [{ type, sev, label }], sev }
function detectDoxx(input, { names = false } = {}) {
  const t = normalize(input);
  if (!t.trim()) return null;
  const low = t.toLowerCase();
  const D = C.doxx.detect;
  const hits = new Map();
  const add = (type, sev) => {
    if (!hits.has(type) || SEV[sev] > SEV[hits.get(type)]) hits.set(type, sev);
  };
  const ctx = DOX_CONTEXT.test(t);

  if (D.has('iplogger') && ipLoggerIn(low)) add('iplogger', 'high');
  if (D.has('terms') && termHit(t)) add('terms', 'high');
  if (D.has('ssn')) {
    if ([...t.matchAll(RE.ssnSep)].length) add('ssn', 'high');
    else if (RE.ssnWord.test(t) && [...t.matchAll(RE.ssnPlain)].length) add('ssn', 'high');
  }
  if (D.has('card') && findCard(t)) add('card', 'high');
  if (D.has('phone') && findPhone(t)) add('phone', ctx ? 'high' : 'medium');
  if (D.has('ip') && findIp(t)) add('ip', ctx ? 'high' : 'medium');
  if (!names && D.has('address')) {
    const a = findAddress(t, ctx);
    if (a) add('address', a);
  }
  if (!names && D.has('coords') && [...t.matchAll(RE.coords)].length) add('coords', ctx ? 'high' : 'medium');
  if (D.has('email') && [...t.matchAll(RE.email)].length) add('email', ctx ? 'medium' : 'low');
  if (!hits.size && !names && D.has('threats') && DOX_THREAT.test(t)) add('threat', 'threat');
  if (!hits.size) return null;

  const out = [...hits].map(([type, sev]) => ({ type, sev, label: LABELS[type] }));
  const sev = out.reduce((a, h) => (SEV[h.sev] > SEV[a] ? h.sev : a), 'threat');
  return { hits: out, sev };
}

/* ================================================================== */
/* CHAT PROTECTION                                                     */
/* ================================================================== */

const msgLog = new Map(); // userId -> [{ id, channelId, at, sig }]
const spamCooldown = new Map();
const hookLog = new Map();
const ownInvites = new Set();

const inList = (channel, ids) => Boolean(channel) && [channel.id, channel.parentId, channel.parent?.parentId].some((x) => x && ids.includes(x));
const hasRole = (member, roleIds) => roleIds.some((r) => member.roles.cache.has(r));
const doxxExempt = (member, channel) => hasRole(member, C.doxx.bypassRoles) || inList(channel, C.doxx.ignoreChannels);
const filterExempt = (member, channel) =>
  isTrusted(member.id) ||
  member.permissions.has(PermissionFlagsBits.Administrator) ||
  hasRole(member, C.filters.bypassRoles) ||
  inList(channel, C.filters.ignoreChannels);

function remember(m) {
  const keepMs = Math.max(60_000, C.doxx.purgeMinutes * 60_000);
  const now = Date.now();
  const arr = (msgLog.get(m.author.id) || []).filter((x) => now - x.at < keepMs);
  arr.push({ id: m.id, channelId: m.channelId, at: now, sig: normalize(m.content).toLowerCase().replace(/\s+/g, ' ').trim() });
  msgLog.set(m.author.id, arr.slice(-100));
}

// deletes a member's messages from the last `ms` (every channel). Returns how many.
async function purgeRecent(guild, userId, ms, skipId = null) {
  const now = Date.now();
  const mine = (msgLog.get(userId) || []).filter((x) => now - x.at < ms && x.id !== skipId);
  const byChannel = new Map();
  for (const x of mine) byChannel.set(x.channelId, [...(byChannel.get(x.channelId) || []), x.id]);
  let n = 0;
  for (const [cid, mids] of byChannel) {
    const ch = guild.channels.cache.get(cid);
    if (!ch?.isTextBased()) continue;
    try {
      if (mids.length === 1) {
        await ch.messages.delete(mids[0]);
        n++;
      } else {
        const done = await ch.bulkDelete(mids, true);
        n += done.size;
      }
    } catch {
      for (const id of mids) await ch.messages.delete(id).then(() => n++).catch(() => {});
    }
  }
  msgLog.set(userId, (msgLog.get(userId) || []).filter((x) => !mine.includes(x)));
  return n;
}

function inviteAllowed(code, guild) {
  const c = code.toLowerCase();
  return C.filters.allowedInvites.has(c) || ownInvites.has(c) || (guild.vanityURLCode && guild.vanityURLCode.toLowerCase() === c);
}

// links, invites, files and new-member limits. Returns null or a violation.
function checkLinks(m, member, t) {
  const low = t.toLowerCase();
  const hosts = hostsIn(low);
  if (C.filters.blockFiles) {
    for (const a of m.attachments.values()) {
      const ext = String(a.name || '').toLowerCase().split('.').pop();
      if (BAD_EXT.has(ext)) return { kind: 'file', label: `Dangerous file (.${ext})`, action: C.filters.fileAction, sev: 'high' };
    }
  }
  if (C.filters.blockPhishing) {
    if (hosts.some(isPhishingHost) || (BAIT.test(low) && hosts.some((h) => !isSafeHost(h)))) {
      return { kind: 'phishing', label: 'Scam / phishing link', action: C.filters.phishingAction, sev: 'high' };
    }
  }
  if (hosts.some((h) => C.filters.blockedDomains.some((d) => hostIs(h, d)))) return { kind: 'blocked', label: 'Blocked website', action: C.filters.linkAction };
  if (C.filters.blockInvites) {
    for (const x of low.matchAll(INVITE_RE)) {
      if (!inviteAllowed(x[1], m.guild)) return { kind: 'invite', label: 'Invite to another server', action: C.filters.linkAction };
    }
  }
  if (C.filters.blockShorteners && hosts.some((h) => SHORTENERS.some((d) => hostIs(h, d)))) {
    return { kind: 'shortener', label: 'Shortened link (these can hide IP loggers)', action: C.filters.linkAction };
  }
  const joinedAgo = Date.now() - (member.joinedTimestamp || 0);
  if (C.filters.newLinkMinutes && hosts.length && joinedAgo < C.filters.newLinkMinutes * 60_000) {
    return { kind: 'newlink', label: `Links are blocked for your first ${plural(C.filters.newLinkMinutes, 'minute')} in the server`, action: 'delete' };
  }
  if (C.filters.newMediaMinutes && (m.attachments.size || m.stickers?.size) && joinedAgo < C.filters.newMediaMinutes * 60_000) {
    return { kind: 'newmedia', label: `Images and files are blocked for your first ${plural(C.filters.newMediaMinutes, 'minute')} in the server`, action: 'delete' };
  }
  return null;
}

/* ================================================================== */
/* HR REVIEW (Yes / No on flagged messages)                            */
/* ================================================================== */

// Held messages live in memory only. They are never written to disk or to the log,
// and are forgotten once HR decides, the time runs out, or the bot restarts.
const reviews = new Map(); // reviewId -> held message
const reviewCards = new Map(); // channelId -> [times], so a flood cannot fill a channel with cards
const isHr = (member) => Boolean(member?.roles?.cache) && C.review.hrRoles.some((r) => member.roles.cache.has(r));
const isPicture = (name) => /\.(?:png|jpe?g|gif|webp|avif|bmp)$/i.test(name);

function canReview(m, kind, sev) {
  if (!C.review.enabled || !C.review.hrRoles.length) return false;
  if (state.raid?.active || state.panic?.active) return false; // no cards while under attack
  if (kind === 'file' || C.review.skip.has(kind)) return false; // .exe and similar files are never sent again
  if (kind === 'doxx' && (!C.review.doxx || SEV[sev] > C.review.doxx)) return false;
  if (reviews.size >= 50 || [...reviews.values()].filter((r) => r.userId === m.author.id).length >= 3) return false;
  const now = Date.now();
  const recentCards = (reviewCards.get(m.channelId) || []).filter((t) => now - t < 60_000);
  reviewCards.set(m.channelId, recentCards);
  return recentCards.length < 6;
}

async function downloadFile(url) {
  try {
    const res = await fetch(url, { signal: AbortSignal.timeout(20_000) });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return Buffer.from(await res.arrayBuffer());
  } catch (err) {
    console.error('[review] could not save an attachment:', err.message);
    return null;
  }
}

// Copies the message BEFORE it is deleted (Discord removes the files of a deleted message).
function holdMessage(m) {
  const max = C.review.maxFileMb * 1024 * 1024;
  let total = [...reviews.values()].reduce((n, r) => n + r.bytes, 0);
  let bytes = 0;
  const files = [...m.attachments.values()].slice(0, 10).map((a) => {
    const size = a.size || 0;
    const fits = size <= max && total + size <= 150 * 1024 * 1024;
    if (fits) {
      total += size;
      bytes += size;
    }
    return { name: a.name || 'file', data: fits ? downloadFile(a.url) : Promise.resolve(null) };
  });
  const stickers = [...(m.stickers?.values?.() || [])].map((x) => x.url).filter(Boolean);
  return { content: [m.content || '', ...stickers].filter(Boolean).join('\n'), files, bytes };
}

const noFence = (x) => String(x).replace(/```/g, "'''");
const codeBlock = (x) => `\`\`\`\n${noFence(x)}\n\`\`\``;

// what everyone in the channel sees: links are taken out, long messages are cut
function previewOf(content) {
  const hidden = normalize(content)
    .replace(/https?:\/\/\S+/gi, '[link hidden]')
    .replace(INVITE_RE, '[link hidden]')
    .replace(URL_RE, '[link hidden]');
  const lines = hidden.split('\n');
  let out = clip(lines.slice(0, 6).join('\n'), 400);
  if (lines.length > 6) out += `\n... (${lines.length} lines in total)`;
  return out.trim();
}

function reviewCard(r) {
  const pics = r.files.filter((f) => isPicture(f.name)).length;
  const others = r.files.length - pics;
  const attached = [pics ? plural(pics, 'picture') : null, others ? plural(others, 'file') : null].filter(Boolean).join(', ');
  const preview = r.hideContent ? '' : previewOf(r.content);
  const said = r.hideContent
    ? '> The message is hidden because it may contain private information. HR can press **View**.'
    : preview
      ? `**They said:**\n${codeBlock(preview)}`
      : null;
  return new ContainerBuilder()
    .setAccentColor(COLORS.yellow)
    .addTextDisplayComponents(
      text(
        [
          '## Message Held For Review',
          `> **From:** <@${r.userId}>`,
          `> **Why:** ${r.label}`,
          attached ? `> **Attached:** ${attached}` : null,
          said,
          '**Should this message be sent?**',
        ]
          .filter(Boolean)
          .join('\n'),
      ),
    )
    .addActionRowComponents(
      new ActionRowBuilder().addComponents(
        new ButtonBuilder().setCustomId(`rev:yes:${r.id}`).setLabel('Yes, send it').setStyle(ButtonStyle.Success),
        new ButtonBuilder().setCustomId(`rev:no:${r.id}`).setLabel('No, keep it deleted').setStyle(ButtonStyle.Danger),
        new ButtonBuilder().setCustomId(`rev:view:${r.id}`).setLabel('View').setStyle(ButtonStyle.Secondary),
      ),
    )
    .addSeparatorComponents(divider())
    .addTextDisplayComponents(text(`-# Only HR can use these buttons. With no answer it stays deleted (ends <t:${unix(r.expires)}:R>).`));
}

async function postReview(m, held, { label, kind, hideContent = false }) {
  const r = {
    ...held,
    id: crypto.randomBytes(5).toString('hex'),
    userId: m.author.id,
    channelId: m.channelId,
    label,
    kind,
    hideContent,
    expires: Date.now() + C.review.minutes * 60_000,
    busy: false,
  };
  reviews.set(r.id, r);
  try {
    const roles = C.review.pingHr ? C.review.hrRoles : [];
    const msg = await m.channel.send({
      components: [...(roles.length ? [text(roles.map((x) => `<@&${x}>`).join(' '))] : []), reviewCard(r)],
      flags: V2,
      allowedMentions: { parse: [], roles },
    });
    r.message = msg;
    reviewCards.set(m.channelId, [...(reviewCards.get(m.channelId) || []), Date.now()]);
    r.timer = setTimeout(() => expireReview(r.id).catch(() => {}), C.review.minutes * 60_000);
  } catch (err) {
    reviews.delete(r.id);
    console.error('[review] could not post the card:', err.message);
  }
}

async function expireReview(id) {
  const r = reviews.get(id);
  if (!r || r.busy) return;
  reviews.delete(id);
  await r.message?.delete().catch(() => {});
}

const loadFiles = async (r) => {
  const loaded = await Promise.all(r.files.map(async (f) => ({ name: f.name, attachment: await f.data })));
  return { files: loaded.filter((f) => f.attachment), lost: loaded.filter((f) => !f.attachment).length };
};

// splits long text at line ends where possible
function chunks(str, size) {
  const out = [];
  let rest = str;
  while (rest.length > size) {
    let cut = rest.lastIndexOf('\n', size);
    if (cut < size / 2) cut = size;
    out.push(rest.slice(0, cut));
    rest = rest.slice(cut).replace(/^\n/, '');
  }
  if (rest) out.push(rest);
  return out;
}

// Sent as a normal message (not a card) so links and GIFs show up like they would have. Nobody is pinged.
async function sendHeld(r, channel) {
  const { files, lost } = await loadFiles(r);
  if (!r.content && !files.length) throw new Error('the picture or file could not be saved (too large, or Discord had already removed it)');
  const head = `**<@${r.userId}> said** *(approved by HR)*:`;
  const parts = `${head}\n${r.content}`.length <= 2000 ? [`${head}\n${r.content}`] : [head, ...chunks(r.content, 2000)];
  const opts = { allowedMentions: { parse: [] } };
  for (let n = 0; n < parts.length - 1; n++) await channel.send({ content: parts[n], ...opts });
  const last = parts[parts.length - 1];
  try {
    await channel.send({ content: last, files, ...opts });
  } catch (err) {
    if (files.length < 2) throw err;
    await channel.send({ content: last, ...opts }); // too much for one message: one file at a time
    for (const f of files) await channel.send({ files: [f], ...opts });
  }
  return lost;
}

async function onReviewButton(i) {
  const [, action, id] = i.customId.split(':');
  if (!isHr(i.member)) return i.reply({ content: 'Only HR can decide this.', flags: EPH });
  const r = reviews.get(id);
  if (!r) {
    return i.update({ components: [card('Review Closed', '> This message is no longer saved (the time ran out or the bot restarted), so it stays deleted.', COLORS.grey)], flags: V2 });
  }
  if (r.busy) return i.reply({ content: 'Someone from HR is already handling this one.', flags: EPH });

  if (action === 'view') {
    await i.deferReply({ flags: EPH });
    const { files, lost } = await loadFiles(r);
    const warn = r.kind === 'phishing' ? '\n**Do not open the link: it looks like a scam.**' : '';
    const parts = r.content ? chunks(noFence(r.content), 1700).map(codeBlock) : ['*No text.*'];
    await i.editReply({
      content: `Only you can see this.${warn}${lost ? `\n${plural(lost, 'file')} could not be saved.` : ''}\n${parts[0]}`,
      files,
      allowedMentions: { parse: [] },
    });
    for (const part of parts.slice(1)) await i.followUp({ content: part, flags: EPH, allowedMentions: { parse: [] } });
    return;
  }

  if (action === 'yes' && r.userId === i.user.id) {
    return i.reply({ content: 'You cannot approve your own message. Ask someone else from HR.', flags: EPH });
  }

  r.busy = true;
  await i.deferUpdate();
  const channel = i.channel || client.channels.cache.get(r.channelId);
  let lost = 0;
  if (action === 'yes') {
    try {
      lost = await sendHeld(r, channel);
    } catch (err) {
      r.busy = false;
      return i.followUp({ content: `I could not send it: ${clean(err.message, 300)}.`, flags: EPH });
    }
  }
  clearTimeout(r.timer);
  reviews.delete(id);
  await i.message.delete().catch(() => {});
  if (lost) await i.followUp({ content: `Sent, but ${plural(lost, 'file')} could not be saved and is missing.`, flags: EPH }).catch(() => {});
  await secLog([
    card(
      action === 'yes' ? 'Held Message Sent' : 'Held Message Declined',
      [`> **HR:** ${who(i.user.id)}`, `> **Written by:** ${who(r.userId)}`, `> **Channel:** <#${r.channelId}>`, `> **It was held for:** ${r.label}`],
      action === 'yes' ? COLORS.green : COLORS.grey,
    ),
  ]);
}

async function handleDoxx(m, member, d, edited) {
  const guild = m.guild;
  const held = canReview(m, 'doxx', d.sev) ? holdMessage(m) : null; // copied before it is deleted
  await m.delete().catch((e) => console.error('[doxx] could not delete:', e.message));
  const action = C.doxx.actions[d.sev];
  const types = d.hits.map((h) => h.label).join(', ');
  if (held) await postReview(m, held, { label: types, kind: 'doxx', hideContent: true });
  let purged = 0;
  if (d.sev === 'high' && C.doxx.purgeMinutes && !untouchable(guild, member)) {
    purged = await purgeRecent(guild, member.id, C.doxx.purgeMinutes * 60_000, m.id);
  }
  if (C.filters.dmUsers && action !== 'none') {
    await dmComponents(member.id, [
      card(
        d.sev === 'threat' ? 'Message removed' : 'Message removed for safety',
        [
          d.sev === 'threat'
            ? `> Your message in **${C.name}** was removed because it looked like a doxxing or swatting threat.`
            : `> Your message in **${C.name}** was removed because it looked like it contained personal information (${types.toLowerCase()}).`,
          '> Never post personal details such as addresses, phone numbers, IP addresses, real names or photos of yourself or anyone else.',
          held ? '> HR will look at it and can still decide to send it.' : null,
        ],
        COLORS.orange,
      ),
    ]);
  }
  const result = await applyAction(guild, member, action, `anti-doxx: ${types}`, { timeoutMin: C.doxx.timeoutMinutes, deleteSeconds: 86_400 });
  const high = d.sev === 'high';
  if (high) addIncident('doxx', 'Personal Info Removed', member.id, `${types} in #${m.channel?.name || '?'} · ${result}`);
  // the info itself is NEVER logged
  await secLog(
    [
      card(
        d.sev === 'threat' ? 'Doxxing Threat Removed' : 'Personal Information Removed',
        [
          `> **Member:** ${who(member.id)}`,
          `> **Channel:** <#${m.channelId}>${edited ? ' *(edited message)*' : ''}`,
          `> **Found:** ${types}`,
          `> **Severity:** ${capFirst(d.sev)}`,
          `> **Action:** ${action === 'delete' ? 'Message deleted' : `Message deleted · ${result}`}`,
          purged ? `> **Also deleted:** ${plural(purged, 'recent message')} from them` : null,
          '-# The message content is not shown here so the information is not spread further.',
        ],
        high ? COLORS.dark : d.sev === 'threat' ? COLORS.red : COLORS.orange,
      ),
    ],
    { ping: high, critical: high && d.hits.some((h) => h.type === 'terms' || h.type === 'iplogger') },
  );
}

async function handleFilter(m, member, f, { purgeMs = 0 } = {}) {
  const guild = m.guild;
  const held = canReview(m, f.kind) ? holdMessage(m) : null; // copied before it is deleted
  await m.delete().catch(() => {});
  if (held) await postReview(m, held, { label: f.label, kind: f.kind });
  const purged = purgeMs ? await purgeRecent(guild, member.id, purgeMs, m.id) : 0;
  if (C.filters.dmUsers && f.action !== 'none') {
    await dmComponents(member.id, [card('Message removed', [`> Your message in **${C.name}** was removed: ${f.label}.`, held ? '> HR will look at it and can still decide to send it.' : null], COLORS.orange)]);
  }
  const result = await applyAction(guild, member, f.action, f.label, { timeoutMin: C.filters.timeoutMinutes, deleteSeconds: f.sev === 'high' ? 3600 : 0 });
  if (f.kind === 'newlink' || f.kind === 'newmedia') return; // routine, not worth a log
  await secLog(
    [
      card(
        f.sev === 'high' ? `Blocked: ${f.label}` : 'Message Removed',
        [
          `> **Member:** ${who(member.id)}`,
          `> **Channel:** <#${m.channelId}>`,
          `> **Reason:** ${f.label}`,
          `> **Action:** ${f.action === 'delete' ? 'Message deleted' : `Message deleted · ${result}`}`,
          purged ? `> **Also deleted:** ${plural(purged, 'recent message')}` : null,
        ],
        f.sev === 'high' ? COLORS.red : COLORS.yellow,
      ),
    ],
    { ping: f.sev === 'high' },
  );
}

async function onWebhookMessage(m) {
  if (!C.filters.webhookSpam || C.filters.allowedWebhooks.has(m.webhookId)) return;
  if (m.flags?.has(MessageFlags.IsCrosspost)) return; // followed announcement channels
  if (m.interactionMetadata || m.webhookId === m.applicationId) return; // slash command replies
  const now = Date.now();
  const arr = (hookLog.get(m.webhookId) || []).filter((x) => now - x.at < 5000);
  arr.push({ at: now, id: m.id, channelId: m.channelId });
  hookLog.set(m.webhookId, arr);
  if (!m.mentions.everyone && arr.length <= 8) return;
  hookLog.delete(m.webhookId);
  await client.deleteWebhook(m.webhookId, { reason: 'LASRP Security: webhook spam / mass ping' }).catch(() => {});
  const ch = m.channel;
  await ch.bulkDelete(arr.map((x) => x.id), true).catch(() => {});
  addIncident('webhook', 'Hijacked Webhook Deleted', null, `#${ch?.name || '?'}`);
  await secLog(
    [
      card(
        'Hijacked Webhook Deleted',
        [`> **Channel:** <#${m.channelId}>`, `> **Webhook:** \`${clean(m.author?.username, 60)}\` · \`${m.webhookId}\``, `> **Why:** ${m.mentions.everyone ? '@everyone / @here ping' : 'message spam'}`],
        COLORS.red,
      ),
    ],
    { ping: true },
  );
}

async function onMessage(m, edited = false) {
  if (!m.guild || m.guild.id !== C.guildId || m.system) return;
  if (m.webhookId) {
    if (!edited) await onWebhookMessage(m);
    return;
  }
  if (!m.author || m.author.bot) return;
  const member = m.member || (await fetchMember(m.guild, m.author.id));
  if (!member) return;

  if (!edited && (m.content || '').startsWith(C.prefix) && (await prefixCommand(m, member))) return;
  if (!edited) remember(m);

  const t = normalize(m.content || '');

  if (C.doxx.enabled && !doxxExempt(member, m.channel)) {
    const d = detectDoxx(t);
    if (d) return handleDoxx(m, member, d, edited);
  }

  if (!C.filters.enabled || filterExempt(member, m.channel)) return;

  const link = checkLinks(m, member, t);
  if (link) return handleFilter(m, member, link);

  if (C.filters.blockEveryone && /@(?:everyone|here)\b/.test(t) && !member.permissionsIn(m.channel).has(PermissionFlagsBits.MentionEveryone)) {
    return handleFilter(m, member, { kind: 'everyone', label: '@everyone / @here ping attempt', action: 'delete' });
  }

  const lineCount = t.split('\n').length;
  if (C.filters.maxLines && lineCount > C.filters.maxLines) {
    return handleFilter(m, member, { kind: 'lines', label: `Too many lines (${lineCount}, the limit is ${C.filters.maxLines})`, action: C.filters.linesAction });
  }

  const mentions = new Set([...m.mentions.users.keys(), ...m.mentions.roles.keys()]).size;
  if (C.filters.maxMentions && mentions > C.filters.maxMentions) {
    return handleFilter(m, member, { kind: 'mentions', label: `Mass mention (${mentions} people / roles)`, action: C.filters.mentionAction });
  }

  if (!edited) {
    const now = Date.now();
    if ((spamCooldown.get(member.id) || 0) > now) return;
    const mine = msgLog.get(member.id) || [];
    const rate = mine.filter((x) => now - x.at < C.filters.spamSeconds * 1000).length;
    const sig = mine[mine.length - 1]?.sig;
    const dupes = sig ? mine.filter((x) => now - x.at < 20_000 && x.sig === sig).length : 0;
    if (rate > C.filters.spamMax || dupes >= C.filters.spamDupes) {
      spamCooldown.set(member.id, now + 30_000);
      return handleFilter(
        m,
        member,
        { kind: 'spam', label: rate > C.filters.spamMax ? `Spam (${rate} messages in ${C.filters.spamSeconds}s)` : `Repeated message (${dupes} times)`, action: C.filters.spamAction },
        { purgeMs: 30_000 },
      );
    }
  }
}

client.on('messageCreate', (m) => onMessage(m).catch((e) => console.error('[chat]', e)));
client.on('messageUpdate', async (o, n) => {
  try {
    if (n.partial) n = await n.fetch().catch(() => null);
    if (!n || (o && !o.partial && o.content === n.content)) return;
    await onMessage(n, true);
  } catch (e) {
    console.error('[chat edit]', e.message);
  }
});

// nicknames / usernames with personal info get reset
async function checkName(member) {
  if (!C.doxx.enabled || !C.doxx.checkNames || member.user.bot || hasRole(member, C.doxx.bypassRoles)) return;
  const nick = member.nickname ? detectDoxx(member.nickname, { names: true }) : null;
  const base = detectDoxx(member.user.globalName || member.user.username || '', { names: true });
  if (!nick && !base) return;
  if (!member.manageable) return;
  const next = base ? 'Moderated Nickname' : null;
  await member.setNickname(next, 'LASRP Security: personal info in name').catch(() => {});
  await secLog([
    card('Name Changed', [`> **Member:** ${who(member.id)}`, `> **Found:** ${(nick || base).hits.map((h) => h.label).join(', ')}`, `> **Done:** ${next ? 'Nickname set to "Moderated Nickname"' : 'Nickname reset'}`], COLORS.orange),
  ]);
}

client.on('guildMemberUpdate', async (o, n) => {
  try {
    if (n.guild.id !== C.guildId) return;
    const q = state.quarantine[n.id];
    if (q && C.enforceQuarantine) {
      const top = myTop(n.guild);
      const extra = n.roles.cache.filter((r) => r.id !== n.guild.id && r.id !== C.quarantineRoleId && !r.managed && r.position < top);
      if (extra.size) {
        await sleep(1000);
        const keep = n.roles.cache.filter((r) => r.id !== n.guild.id && (r.managed || r.position >= top)).map((r) => r.id);
        if (C.quarantineRoleId && q.withRole !== false) keep.push(C.quarantineRoleId);
        await n.roles.set(keep, 'LASRP Security: still quarantined (use /security release)').catch(() => {});
        await secLog([card('Quarantine Enforced', [`> **Member:** ${who(n.id)}`, `> Someone gave them ${plural(extra.size, 'role')} while they were quarantined. Removed again.`], COLORS.orange)]);
      }
    }
    if (o?.nickname !== n.nickname) await checkName(n);
  } catch (e) {
    console.error('[member update]', e.message);
  }
});

client.on('threadCreate', async (thread, isNew) => {
  try {
    if (!isNew || thread.guild?.id !== C.guildId || !C.doxx.enabled) return;
    const d = detectDoxx(thread.name, { names: true });
    if (!d) return;
    const owner = thread.ownerId ? await fetchMember(thread.guild, thread.ownerId) : null;
    if (owner && doxxExempt(owner, thread)) return;
    await thread.delete('LASRP Security: personal info in the thread name').catch(() => {});
    const result = owner ? await applyAction(thread.guild, owner, C.doxx.actions[d.sev], 'anti-doxx: thread name', { timeoutMin: C.doxx.timeoutMinutes }) : 'Nothing';
    await secLog([
      card('Thread Removed', [`> **Created by:** ${owner ? who(owner.id) : 'Unknown'}`, `> **Found in its name:** ${d.hits.map((h) => h.label).join(', ')}`, `> **Action:** Thread deleted · ${result}`], COLORS.orange),
    ]);
  } catch (e) {
    console.error('[thread]', e.message);
  }
});

client.on('inviteCreate', (x) => {
  if (x.guild?.id === C.guildId) ownInvites.add(x.code.toLowerCase());
});

/* ================================================================== */
/* COMMANDS                                                            */
/* ================================================================== */

const onOff = (o) =>
  o
    .setName('mode')
    .setDescription('On or off')
    .setRequired(true)
    .addChoices({ name: 'On', value: 'on' }, { name: 'Off', value: 'off' });

const securityCommand = new SlashCommandBuilder()
  .setName('security')
  .setDescription('LASRP Security controls')
  .setDefaultMemberPermissions(PermissionFlagsBits.Administrator)
  .addSubcommand((s) => s.setName('status').setDescription('Show what is protected and how'))
  .addSubcommand((s) => s.setName('scan').setDescription('Check the server for security risks'))
  .addSubcommand((s) => s.setName('incidents').setDescription('Recent nukes, raids and doxxing attempts that were stopped'))
  .addSubcommand((s) =>
    s
      .setName('lockdown')
      .setDescription('Stop @everyone from talking in every channel')
      .addStringOption(onOff)
      .addStringOption((o) => o.setName('reason').setDescription('Reason').setMaxLength(300)),
  )
  .addSubcommand((s) =>
    s
      .setName('panic')
      .setDescription('Emergency: strip dangerous permissions from every role, lock channels, pause invites')
      .addStringOption(onOff)
      .addStringOption((o) => o.setName('reason').setDescription('Reason').setMaxLength(300)),
  )
  .addSubcommand((s) => s.setName('raidmode').setDescription('Turn raid mode on or off').addStringOption(onOff))
  .addSubcommand((s) =>
    s
      .setName('quarantine')
      .setDescription('Take all roles from a member and quarantine them')
      .addUserOption((o) => o.setName('member').setDescription('Member').setRequired(true))
      .addStringOption((o) => o.setName('reason').setDescription('Reason').setRequired(true).setMaxLength(300)),
  )
  .addSubcommand((s) =>
    s
      .setName('release')
      .setDescription('Release a member this bot quarantined and give their roles back')
      .addUserOption((o) => o.setName('member').setDescription('Member').setRequired(true))
      .addStringOption((o) => o.setName('reason').setDescription('Reason').setMaxLength(300)),
  )
  .addSubcommand((s) => s.setName('quarantined').setDescription('Everyone this bot has quarantined'))
  .addSubcommand((s) => s.setName('backup').setDescription('Save a backup of all roles and channels now'))
  .addSubcommand((s) => s.setName('restore').setDescription('Rebuild roles and channels that are missing since the last backup'))
  .toJSON();

const VIEW_ONLY = new Set(['status', 'scan', 'incidents', 'quarantined']);
const reply = (i, title, lines, color = C.color) =>
  i.editReply({ components: [card(title, lines, color)], flags: V2, allowedMentions: { parse: [] } });

function statusLines(guild) {
  const N = C.nuke;
  const top = guild.members.me.roles.highest;
  const atTop = top.id === guild.roles.highest.id;
  const limits = Object.entries(N.limits)
    .map(([, v]) => `${v.label} **${v.limit < 0 ? 'off' : v.limit}**`)
    .join(' · ');
  const day = state.incidents.filter((x) => Date.now() - x.at < 86_400_000).length;
  return [
    '### Protection',
    `> **Anti-Nuke:** ${N.enabled ? 'On' : 'Off'} · punishment **${N.punishment}** (bots **${N.botPunishment}**) · auto-restore **${N.autoRestore ? 'on' : 'off'}** · auto-panic **${N.autoPanic ? 'on' : 'off'}**`,
    `> **Anti-Raid:** ${C.raid.enabled ? 'On' : 'Off'} · **${C.raid.joins}** joins in **${C.raid.seconds}s** = raid · new joiners **${C.raid.action}** · accounts under **${C.raid.minAgeDays}** days: **${C.raid.youngAction}**`,
    `> **Anti-Doxx:** ${C.doxx.enabled ? 'On' : 'Off'} · high **${C.doxx.actions.high}** · medium **${C.doxx.actions.medium}** · low **${C.doxx.actions.low}** · threats **${C.doxx.actions.threat}** · protected terms **${C.doxx.terms.length}**`,
    `> **Chat Filter:** ${C.filters.enabled ? 'On' : 'Off'} · spam **${C.filters.spamMax}/${C.filters.spamSeconds}s** · mentions **${C.filters.maxMentions || 'off'}** · invites **${C.filters.blockInvites ? 'blocked' : 'allowed'}** · phishing **${C.filters.blockPhishing ? 'blocked' : 'allowed'}** · files **${C.filters.blockFiles ? 'blocked' : 'allowed'}**`,
    `> **HR Review:** ${C.review.enabled && C.review.hrRoles.length ? `On · decided by ${C.review.hrRoles.map((r) => `<@&${r}>`).join(' ')} · waiting **${reviews.size}**` : 'Off (set HR_ROLE_IDS)'}`,
    '### Right Now',
    `> **Raid mode:** ${state.raid?.active ? `On since <t:${unix(state.raid.since)}:R>` : 'Off'} · **Lockdown:** ${state.lockdown?.active ? 'On' : 'Off'} · **Panic:** ${state.panic?.active ? 'On' : 'Off'}`,
    `> **Quarantined:** ${Object.keys(state.quarantine).length} · **Incidents (24h):** ${day}`,
    `> **Last backup:** ${state.backup ? `<t:${unix(state.backup.at)}:R> (${state.backup.roles.length} roles, ${state.backup.channels.length} channels)` : 'None yet'}`,
    `> **My role:** ${atTop ? 'At the top of the role list (good)' : '**NOT at the top**: I cannot stop anyone with a higher role'}`,
    `> **Trusted users:** ${C.whitelist.size} · **Security admins:** ${C.admins.size} (+ owner)`,
    `### Anti-Nuke Limits (per ${Math.round(N.windowMs / 1000)}s)`,
    `-# ${limits}`,
    '-# All settings are changed in .env (Railway Variables) and apply after a restart.',
  ];
}

async function scanLines(guild) {
  const me = guild.members.me;
  const myRole = me.roles.highest;
  const out = [];
  const good = (s) => out.push(`> **Good:** ${s}`);
  const risk = (s) => out.push(`> **Risk:** ${s}`);

  if (myRole.id === guild.roles.highest.id) good('My role is at the very top, so only the owner can touch me.');
  else {
    const above = guild.roles.cache.filter((r) => r.position > myRole.position).map((r) => `<@&${r.id}>`);
    risk(`My role is not at the top. These roles are above me and can't be stopped: ${above.slice(0, 10).join(' ')}. Drag my role to the top.`);
  }
  if (me.permissions.has(PermissionFlagsBits.Administrator)) good('I have Administrator.');
  else {
    const need = ['ViewAuditLog', 'ManageRoles', 'ManageChannels', 'BanMembers', 'KickMembers', 'ModerateMembers', 'ManageWebhooks', 'ManageGuild', 'ManageMessages', 'ManageNicknames'];
    const missing = need.filter((p) => !me.permissions.has(PermissionFlagsBits[p]));
    if (missing.length) risk(`I am missing: ${missing.join(', ')}. Give me Administrator.`);
  }
  const strong = guild.members.cache.filter((m) => m.id !== guild.ownerId && m.id !== me.id && m.roles.highest.position >= myRole.position);
  if (strong.size) risk(`${plural(strong.size, 'member')} have a role equal to or above mine: ${strong.map((m) => `<@${m.id}>`).slice(0, 10).join(' ')}`);
  const adminRoles = guild.roles.cache.filter((r) => r.id !== guild.id && !r.managed && r.permissions.has(PermissionFlagsBits.Administrator));
  out.push(`> **Info:** ${plural(adminRoles.size, 'role')} have Administrator${adminRoles.size ? `: ${adminRoles.map((r) => `<@&${r.id}> (${r.members.size})`).slice(0, 10).join(', ')}` : ''}`);
  const risky = guild.members.cache.filter((m) => !m.user.bot && !isTrusted(m.id) && m.permissions.bitfield & C.nuke.dangerousPerms);
  if (risky.size) out.push(`> **Info:** ${plural(risky.size, 'member')} who are not trusted have dangerous permissions (the anti-nuke watches them): ${risky.map((m) => `<@${m.id}>`).slice(0, 15).join(' ')}`);
  const bots = guild.members.cache.filter((m) => m.user.bot && m.id !== me.id && !isTrusted(m.id) && !C.nuke.allowedBots.has(m.id));
  if (bots.size) risk(`${plural(bots.size, 'bot')} are not in WHITELIST_USER_IDS / ALLOWED_BOT_IDS: ${bots.map((m) => `<@${m.id}>`).slice(0, 10).join(' ')}. If one is yours, whitelist it, or the anti-nuke may punish it.`);
  if (guild.roles.everyone.permissions.bitfield & C.nuke.dangerousPerms) risk('@everyone has dangerous permissions. Remove them.');
  else good('@everyone has no dangerous permissions.');
  try {
    const hooks = await guild.fetchWebhooks();
    out.push(`> **Info:** ${plural(hooks.size, 'webhook')} exist. Delete any you do not recognise (a leaked webhook link lets anyone post).`);
  } catch {
    /* no permission */
  }
  if (guild.mfaLevel === 1) good('Staff need 2FA to use moderation powers.');
  else risk('Server Settings > Safety Setup: turn on "Require 2FA for moderator actions". A hacked staff account then cannot nuke without the 2FA code.');
  if (guild.verificationLevel >= GuildVerificationLevel.Medium) good('Verification level is medium or higher.');
  else risk('Verification level is low. Set it to at least Medium.');
  if (!C.quarantineRoleId || !guild.roles.cache.has(C.quarantineRoleId)) risk('QUARANTINE_ROLE_ID is not set or does not exist (quarantine will only take roles away).');
  else if (guild.roles.cache.get(C.quarantineRoleId).position >= myRole.position) risk('The quarantine role is above my role. Move it below me.');
  else good('Quarantine role is set up.');
  if (!C.logChannelId || !guild.channels.cache.has(C.logChannelId)) risk('SECURITY_LOG_CHANNEL_ID is not set or does not exist.');
  if (!C.whitelist.size) risk('WHITELIST_USER_IDS is empty. Add your other bots (Management, Tickets, Embeds) so they are not treated as attackers.');
  return out;
}

async function onSecurity(i) {
  const sub = i.options.getSubcommand();
  if (VIEW_ONLY.has(sub) ? !canView(i.member) : !isSecAdmin(i.user.id)) {
    return i.reply({ content: 'Only the server owner and SECURITY_ADMIN_IDS can use this.', flags: EPH });
  }
  await i.deferReply({ flags: EPH });
  const guild = i.guild;
  const reason = i.options.getString('reason') || 'No reason given';
  const mode = i.options.getString('mode');

  switch (sub) {
    case 'status':
      return reply(i, 'LASRP Security', statusLines(guild));
    case 'scan':
      await guild.members.fetch().catch(() => {});
      return reply(i, 'Security Scan', await scanLines(guild));
    case 'incidents': {
      const rows = state.incidents.slice(0, 15).map((x) => `> \`${x.id}\` · <t:${unix(x.at)}:R> · **${x.title}**${x.userId ? ` · <@${x.userId}>` : ''}\n> -# ${x.summary}`);
      return reply(i, 'Recent Incidents', rows.length ? rows : '> Nothing has happened yet.');
    }
    case 'lockdown': {
      if (mode === 'on') {
        const r = await lockdownOn(guild, i.user.id, reason);
        if (r.already) return reply(i, 'Lockdown', '> The server is already locked down.');
        addIncident('lockdown', 'Lockdown On', i.user.id, reason);
        await secLog([card('Lockdown On', [`> **By:** ${who(i.user.id)}`, `> **Reason:** ${clean(reason, 300)}`, `> **Channels locked:** ${r.n}`], COLORS.red)], { ping: true });
        return reply(i, 'Lockdown On', `> ${plural(r.n, 'channel')} locked. Use \`/security lockdown off\` to unlock.`, COLORS.red);
      }
      const r = await lockdownOff(guild);
      if (r.notActive) return reply(i, 'Lockdown', '> The server is not locked down.');
      await secLog([card('Lockdown Off', [`> **By:** ${who(i.user.id)}`, `> **Channels unlocked:** ${r.n}`], COLORS.green)]);
      return reply(i, 'Lockdown Off', `> ${plural(r.n, 'channel')} unlocked.`, COLORS.green);
    }
    case 'panic': {
      if (mode === 'on') {
        const r = await panicOn(guild, i.user.id, reason);
        if (r.already) return reply(i, 'Panic Mode', '> Panic mode is already on.');
        return reply(i, 'Panic Mode On', `> ${plural(r.stripped, 'role')} stripped of dangerous permissions, ${plural(r.locked, 'channel')} locked.`, COLORS.dark);
      }
      const r = await panicOff(guild, i.user.id);
      if (r.notActive) return reply(i, 'Panic Mode', '> Panic mode is not on.');
      return reply(i, 'Panic Mode Off', `> ${plural(r.restored, 'role')} got their permissions back.`, COLORS.green);
    }
    case 'raidmode': {
      if (mode === 'on') {
        const r = await raidOn(guild, i.user.id, `Turned on by ${i.user.username}`);
        return reply(i, 'Raid Mode', r.already ? '> Raid mode is already on.' : '> Raid mode is on.', COLORS.red);
      }
      const r = await raidOff(guild, i.user.id);
      return reply(i, 'Raid Mode', r.notActive ? '> Raid mode is not on.' : '> Raid mode is off.', COLORS.green);
    }
    case 'quarantine': {
      const user = i.options.getUser('member', true);
      if (isSecAdmin(user.id) && !isOwner(i.user.id)) return reply(i, 'Not Possible', '> Only the owner can quarantine a security admin.', COLORS.red);
      const r = await quarantineMember(guild, user.id, { reason, by: i.user.id });
      if (!r.ok) return reply(i, 'Not Possible', `> <@${user.id}> ${r.err}.`, COLORS.red);
      addIncident('quarantine', 'Quarantined', user.id, `By ${i.user.username}: ${reason}`);
      await secLog([card('Member Quarantined', [`> **Member:** ${who(user.id)}`, `> **By:** ${who(i.user.id)}`, `> **Reason:** ${clean(reason, 300)}`, `> **Roles taken:** ${r.removed}`], COLORS.orange)]);
      return reply(i, 'Quarantined', `> <@${user.id}> was quarantined (${plural(r.removed, 'role')} taken). Release them with \`/security release\`.`, COLORS.orange);
    }
    case 'release': {
      const user = i.options.getUser('member', true);
      const r = await releaseMember(guild, user.id, i.user.username);
      if (!r.ok) return reply(i, 'Not Possible', `> <@${user.id}> ${r.err}.`, COLORS.red);
      await secLog([card('Member Released', [`> **Member:** ${who(user.id)}`, `> **By:** ${who(i.user.id)}`, `> **Reason:** ${clean(reason, 300)}`, r.left ? '> They had left, so only the record was cleared.' : `> **Roles given back:** ${r.restored}`], COLORS.green)]);
      return reply(i, 'Released', r.left ? '> They had left the server, so the record was cleared.' : `> <@${user.id}> was released and got ${plural(r.restored, 'role')} back.`, COLORS.green);
    }
    case 'quarantined': {
      const rows = Object.entries(state.quarantine).slice(0, 25).map(([id, q]) => `> <@${id}> · <t:${unix(q.at)}:R> · ${clean(q.reason, 80)}`);
      return reply(i, 'Quarantined Members', rows.length ? rows : '> Nobody is quarantined by this bot.');
    }
    case 'backup': {
      const r = takeBackup(guild, i.user.id);
      return reply(i, 'Backup Saved', `> Saved ${r.roles} roles and ${r.channels} channels with all their permissions.`, COLORS.green);
    }
    case 'restore': {
      if (!state.backup) return reply(i, 'No Backup', '> There is no backup yet. Use `/security backup` first.');
      const missingRoles = state.backup.roles.filter((r) => !guild.roles.cache.has(r.id) && !roleIdMap.has(r.id)).length;
      const missingChannels = state.backup.channels.filter((c) => !guild.channels.cache.has(c.id) && !channelIdMap.has(c.id) && REBUILDABLE.has(c.type)).length;
      if (!missingRoles && !missingChannels) return reply(i, 'Nothing To Restore', '> Every role and channel from the last backup still exists.', COLORS.green);
      return i.editReply({
        components: [
          card('Restore From Backup?', [`> Backup from <t:${unix(state.backup.at)}:R>.`, `> This rebuilds **${plural(missingRoles, 'role')}** and **${plural(missingChannels, 'channel')}** that are missing now, with their permissions.`], COLORS.yellow),
          new ActionRowBuilder().addComponents(
            new ButtonBuilder().setCustomId(`sec:restore:${i.user.id}`).setLabel('Restore').setStyle(ButtonStyle.Danger),
            new ButtonBuilder().setCustomId(`sec:cancel:${i.user.id}`).setLabel('Cancel').setStyle(ButtonStyle.Secondary),
          ),
        ],
        flags: V2,
      });
    }
  }
}

async function restoreFromBackup(guild) {
  const done = {};
  const bump = (k) => (done[k] = (done[k] || 0) + 1);
  for (const r of [...state.backup.roles].sort((a, b) => a.position - b.position)) {
    if (guild.roles.cache.has(r.id) || roleIdMap.has(r.id)) continue;
    if (await recreateRole(guild, r).catch(() => null)) bump('roles rebuilt');
  }
  const chans = state.backup.channels.filter((c) => !guild.channels.cache.has(c.id) && !channelIdMap.has(c.id));
  for (const c of [...chans].sort((a, b) => (a.type === ChannelType.GuildCategory ? -1 : 0) - (b.type === ChannelType.GuildCategory ? -1 : 0))) {
    if (await recreateChannel(guild, c).catch(() => null)) bump('channels rebuilt');
  }
  return done;
}

async function onButton(i) {
  const [, action, ownerId] = i.customId.split(':');
  if (i.user.id !== ownerId || !isSecAdmin(i.user.id)) return i.reply({ content: 'This is not for you.', flags: EPH });
  if (action === 'cancel') return i.update({ components: [card('Cancelled', '> Nothing was changed.', COLORS.grey)], flags: V2 });
  if (action === 'restore') {
    await i.update({ components: [card('Restoring...', '> Rebuilding missing roles and channels. This can take a minute.', COLORS.yellow)], flags: V2 });
    const done = await restoreFromBackup(i.guild);
    addIncident('restore', 'Restored From Backup', i.user.id, doneText(done));
    await secLog([card('Restored From Backup', [`> **By:** ${who(i.user.id)}`, `> **Done:** ${doneText(done)}`], COLORS.green)]);
    return i.editReply({ components: [card('Restore Complete', `> ${doneText(done)}`, COLORS.green)], flags: V2 });
  }
}

client.on('interactionCreate', async (i) => {
  try {
    if (i.guildId !== C.guildId) return;
    if (i.isChatInputCommand() && i.commandName === 'security') return await onSecurity(i);
    if (i.isButton() && i.customId.startsWith('sec:')) return await onButton(i);
    if (i.isButton() && i.customId.startsWith('rev:')) return await onReviewButton(i);
  } catch (err) {
    console.error('[command]', err);
    const payload = { content: 'Something went wrong. Check the bot console.', flags: EPH };
    if (i.deferred || i.replied) i.followUp(payload).catch(() => {});
    else if (i.isRepliable()) i.reply(payload).catch(() => {});
  }
});

// !panic [reason] · !unpanic · !raidmode on|off   (owner + SECURITY_ADMIN_IDS, fast to type during an attack)
async function prefixCommand(m, member) {
  const [cmdRaw, ...args] = m.content.slice(C.prefix.length).trim().split(/\s+/);
  const cmd = (cmdRaw || '').toLowerCase();
  if (!['panic', 'unpanic', 'raidmode'].includes(cmd)) return false;
  if (!isSecAdmin(member.id)) return false; // not allowed: the message goes through the normal filters
  const say = (content) => m.reply({ content, allowedMentions: { parse: [], repliedUser: false } }).catch(() => {});
  if (cmd === 'panic') {
    const r = await panicOn(m.guild, member.id, args.join(' ') || 'Started with !panic');
    await say(r.already ? 'Panic mode is already on.' : `Panic mode on: ${plural(r.stripped, 'role')} stripped, ${plural(r.locked, 'channel')} locked. Use \`${C.prefix}unpanic\` to undo.`);
  } else if (cmd === 'unpanic') {
    const r = await panicOff(m.guild, member.id);
    await say(r.notActive ? 'Panic mode is not on.' : `Panic mode off: ${plural(r.restored, 'role')} got their permissions back.`);
  } else {
    const on = (args[0] || '').toLowerCase() !== 'off';
    const r = on ? await raidOn(m.guild, member.id, `Turned on by ${member.user.username}`) : await raidOff(m.guild, member.id);
    await say(on ? (r.already ? 'Raid mode is already on.' : 'Raid mode is on.') : r.notActive ? 'Raid mode is not on.' : 'Raid mode is off.');
  }
  return true;
}

/* ================================================================== */
/* START                                                               */
/* ================================================================== */

client.once('clientReady', async () => {
  console.log(`[security] logged in as ${client.user.tag}`);
  loadState();
  console.log(`[security] data is saved in ${STATE_FILE}${process.env.RAILWAY_VOLUME_MOUNT_PATH ? ' (Railway Volume)' : ' (NOT on a volume: wiped on redeploy)'}`);

  let guild;
  try {
    guild = await client.guilds.fetch(C.guildId);
  } catch {
    console.error(`\nCould not find a server with GUILD_ID=${C.guildId}. The bot is in:`);
    for (const g of client.guilds.cache.values()) console.error(`  ${g.name}  ->  ${g.id}`);
    process.exit(1);
  }

  const warnings = [];
  try {
    await guild.members.fetch();
  } catch (err) {
    warnings.push('Could not load members. Turn on "Server Members Intent" in the Developer Portal.');
    console.error('[security] members:', err.message);
  }
  await guild.roles.fetch().catch(() => {});
  await guild.channels.fetch().catch(() => {});
  try {
    await guild.commands.set([securityCommand]);
  } catch (err) {
    console.error('[security] could not register /security:', err.message);
  }

  const me = guild.members.me;
  if (me.roles.highest.id !== guild.roles.highest.id) warnings.push('My role is NOT at the top of the role list. Drag it to the very top, or I cannot stop anyone above it.');
  if (!me.permissions.has(PermissionFlagsBits.Administrator)) warnings.push('I do not have Administrator. Give it to me so I can undo every kind of damage.');
  if (!me.permissions.has(PermissionFlagsBits.ViewAuditLog)) warnings.push('I cannot see the audit log, so the ANTI-NUKE IS OFF. Give me View Audit Log.');
  if (C.quarantineRoleId && !guild.roles.cache.has(C.quarantineRoleId)) warnings.push('QUARANTINE_ROLE_ID is not a role in this server.');
  if (!C.logChannelId) warnings.push('SECURITY_LOG_CHANNEL_ID is not set, so nothing is logged in Discord.');
  if (C.review.enabled && !C.review.hrRoles.length) warnings.push('HR_ROLE_IDS is empty, so flagged messages are deleted without asking HR.');
  for (const id of C.review.hrRoles) if (!guild.roles.cache.has(id)) warnings.push(`HR_ROLE_IDS: ${id} is not a role in this server.`);
  if (!C.whitelist.size) warnings.push('WHITELIST_USER_IDS is empty. Add your other bots so they are not treated as attackers.');

  try {
    const invites = await guild.invites.fetch();
    for (const code of invites.keys()) ownInvites.add(code.toLowerCase());
  } catch {
    /* needs Manage Server */
  }

  if (!state.backup || Date.now() - state.backup.at > C.backupMinutes * 60_000) {
    const b = takeBackup(guild, 'auto');
    if (b.roles !== undefined) console.log(`[backup] saved ${b.roles} roles and ${b.channels} channels`);
  }
  setInterval(() => {
    const g = G();
    if (g) takeBackup(g, 'auto');
  }, C.backupMinutes * 60_000);

  // raid mode turns itself off once it calms down; old memory is cleared
  setInterval(async () => {
    const g = G();
    if (g && state.raid?.active && state.raid.auto && Date.now() - state.raid.lastWave > C.raid.minutes * 60_000) await raidOff(g, 'system').catch(() => {});
    const now = Date.now();
    for (const [id, until] of neutralized) if (until < now) neutralized.delete(id);
    for (const [id, recs] of tracker) {
      const fresh = recs.filter((r) => now - r.at < C.nuke.windowMs);
      if (fresh.length) tracker.set(id, fresh);
      else tracker.delete(id);
    }
    for (const map of [recent.channels, recent.roles, recent.emojis]) for (const [id, v] of map) if (now - v.at > 30 * 60_000) map.delete(id);
    for (const [id, until] of spamCooldown) if (until < now) spamCooldown.delete(id);
    const keepMs = Math.max(60_000, C.doxx.purgeMinutes * 60_000);
    for (const [id, arr] of msgLog) {
      const fresh = arr.filter((x) => now - x.at < keepMs);
      if (fresh.length) msgLog.set(id, fresh);
      else msgLog.delete(id);
    }
  }, 30_000);

  for (const w of warnings) console.warn(`[security] WARNING: ${w}`);
  console.log(
    `[security] anti-nuke=${C.nuke.enabled} anti-raid=${C.raid.enabled} anti-doxx=${C.doxx.enabled} chat=${C.filters.enabled} trusted=${C.whitelist.size} admins=${C.admins.size}`,
  );
  await secLog([
    card(
      'LASRP Security Online',
      [
        `> **Anti-Nuke:** ${C.nuke.enabled ? 'On' : 'Off'} · **Anti-Raid:** ${C.raid.enabled ? 'On' : 'Off'} · **Anti-Doxx:** ${C.doxx.enabled ? 'On' : 'Off'} · **Chat Filter:** ${C.filters.enabled ? 'On' : 'Off'}`,
        ...(warnings.length ? ['### Fix These', ...warnings.map((w) => `> ${w}`)] : ['> Everything is set up correctly.']),
        '-# Run `/security scan` for a full check of the server.',
      ],
      warnings.length ? COLORS.yellow : COLORS.green,
    ),
  ]);
});

process.on('unhandledRejection', (err) => console.error('[security] unhandled error:', err));

if (require.main === module) {
  const missing = ['DISCORD_TOKEN', 'GUILD_ID'].filter((k) => !raw(k));
  if (missing.length) {
    console.error(`\nMissing in .env: ${missing.join(', ')}\n`);
    process.exit(1);
  }
  client.login(C.token).catch((err) => {
    console.error(`\nLogin failed: ${err.message}`);
    if (/disallowed intents/i.test(err.message)) {
      console.error('Fix: Developer Portal > your app > Bot > turn ON "Server Members Intent" and "Message Content Intent".');
    } else if (/token/i.test(err.message)) {
      console.error('Fix: reset the token in the Developer Portal and paste the new one into DISCORD_TOKEN.');
    }
    process.exit(1);
  });
} else {
  // loaded by a test: expose the pure parts
  module.exports = { C, detectDoxx, checkLinks, isPhishingHost, ipLoggerIn, classify, track, statusLines, state, client, reviews, reviewCard, previewOf, securityCommand };
}
