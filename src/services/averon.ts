import { io, type Socket } from 'socket.io-client';

import Env from '@/utils/env';

type ApiError = { error?: string; message?: string; details?: unknown };
type PasskeyDescriptorJson = Pick<PublicKeyCredentialDescriptor, 'type' | 'transports'> & { id: string };
type PasskeyRegistrationOptions = Omit<PublicKeyCredentialCreationOptions, 'challenge' | 'user' | 'excludeCredentials'> & {
  challenge: string;
  user: Omit<PublicKeyCredentialUserEntity, 'id'> & { id: string };
  excludeCredentials?: PasskeyDescriptorJson[];
};
type PasskeyLoginOptions = Omit<PublicKeyCredentialRequestOptions, 'challenge' | 'allowCredentials'> & {
  challenge: string;
  allowCredentials?: PasskeyDescriptorJson[];
};
type User = { id: string; username: string; email?: string; bio?: string; avatarUrl?: string | null; status: 'online' | 'away' | 'busy' | 'offline'; lastSeenAt?: string };
type Message = {
  id: string;
  senderId: string;
  recipientId?: string;
  channelId?: string;
  serverId?: string;
  content: string;
  createdAt: string;
  editedAt?: string | null;
  readAt?: string | null;
  deleted?: boolean;
  attachment?: { id: string; originalName: string; mimeType: string; sizeBytes: number } | null;
  senderUsername?: string;
  senderAvatarUrl?: string | null;
};
type Page<T> = { messages: T[]; hasMore: boolean; total?: number; page?: number; pageSize?: number };

let accessToken: string | null = null;
let realtime: Socket | null = null;
let sessionRevokedHandler: (() => void | Promise<void>) | null = null;

type RealtimeAck<T> = {
  ok: boolean;
  error?: string;
  message?: T;
  retryAfterSeconds?: number;
};

function emitRealtime<T>(
  event: string,
  payload: Record<string, unknown>
): Promise<T | undefined> {
  if (!realtime?.connected) return Promise.reject(new Error('AVERON realtime is not connected'));

  return new Promise((resolve, reject) => {
    realtime!.timeout(10000).emit(
      event,
      payload,
      (timeoutError: Error | null, response: RealtimeAck<T>) => {
        if (timeoutError) {
          reject(new Error('AVERON realtime acknowledgement timed out'));
          return;
      }
      if (!response?.ok) {
        const error = new Error(response?.error || 'AVERON realtime request failed');
        Object.assign(error, { retryAfterSeconds: response?.retryAfterSeconds });
        reject(error);
        return;
      }
      resolve(response.message);
      }
    );
  });
}

function apiUrl(): string {
  const value = Env.get().AVERON_API_URL.trim().replace(/\/+$/, '');
  if (!value) throw new Error('AVERON_API_URL is not configured');
  return value;
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  headers.set('Accept', 'application/json');
  if (init.body) headers.set('Content-Type', 'application/json');
  if (accessToken) headers.set('Authorization', `Bearer ${accessToken}`);

  const response = await fetch(`${apiUrl()}${path}`, { ...init, headers });
  if (response.status === 204) return undefined as T;

  const body = (await response.json().catch(() => ({}))) as T & ApiError;
  if (!response.ok) {
    const error = new Error(body.message || body.error || `AVERON API error: ${response.status}`);
    Object.assign(error, { status: response.status, details: body.details });
    throw error;
  }
  return body;
}

export const averon = {
  setAccessToken(token: string | null): void {
    accessToken = token;
  },

  setSessionRevokedHandler(handler: (() => void | Promise<void>) | null): void {
    sessionRevokedHandler = handler;
  },

  async register(input: { username: string; email: string; password: string; website?: string }) {
    return await request<{ user: Pick<User, 'id' | 'username'>; accessToken: string; refreshToken: string; tokenType: string }>('/auth/register', { method: 'POST', body: JSON.stringify(input) });
  },

  async login(input: { email: string; password: string }) {
    return await request<{ user?: User; accessToken?: string; refreshToken?: string; tokenType?: string; requiresTwoFactor?: boolean; challengeToken?: string }>('/auth/login', {
      method: 'POST',
      body: JSON.stringify(input),
    });
  },

  async verifyTwoFactorLogin(challengeToken: string, code: string) {
    return await request<{ user: User; accessToken: string; refreshToken: string; tokenType: string }>('/auth/2fa/verify-login', { method: 'POST', body: JSON.stringify({ challengeToken, code }) });
  },

  async twoFactorStatus() {
    return await request<{ enabled: boolean; remainingRecoveryCodes: number }>('/auth/2fa/status');
  },

  async setupTwoFactor() {
    return await request<{ secret: string; otpauthUri: string }>('/auth/2fa/setup', { method: 'POST', body: JSON.stringify({}) });
  },

  async enableTwoFactor(code: string) {
    return await request<{ enabled: boolean; recoveryCodes: string[] }>('/auth/2fa/enable', { method: 'POST', body: JSON.stringify({ code }) });
  },

  async regenerateRecoveryCodes(password: string, code: string) {
    return await request<{ recoveryCodes: string[]; remainingRecoveryCodes: number }>('/auth/2fa/recovery-codes/regenerate', { method: 'POST', body: JSON.stringify({ password, code }) });
  },
  async disableTwoFactor(password: string, code: string) {
    return await request<{ disabled: boolean }>('/auth/2fa/disable', { method: 'POST', body: JSON.stringify({ password, code }) });
  },

  async changePassword(currentPassword: string, newPassword: string, code?: string) {
    return await request<{ changed: boolean; sessionsRevoked: boolean }>('/auth/password/change', { method: 'POST', body: JSON.stringify({ currentPassword, newPassword, code }) });
  },

  async securityEvents(limit = 30) {
    return await request<{
      events: Array<{
        id: string;
        eventType: string;
        ipAddress: string | null;
        userAgent: string | null;
        details: Record<string, unknown>;
        createdAt: string;
      }>;
    }>(`/auth/security/events?limit=${limit}`);
  },

  async emailStatus() {
    return await request<{ email: string; verified: boolean; verifiedAt: string | null }>('/auth/email/status');
  },

  async sendVerificationEmail() {
    return await request<{ accepted: boolean; alreadyVerified?: boolean }>('/auth/email/verification/send', { method: 'POST', body: JSON.stringify({}) });
  },

  async requestEmailChange(newEmail: string, password: string, code?: string) {
    return await request<{ accepted: boolean }>('/auth/email/change/request', {
      method: 'POST',
      body: JSON.stringify({ newEmail, password, code }),
    });
  },

  async requestPasswordReset(email: string) {
    return await request<{ accepted: boolean }>('/auth/password/forgot', { method: 'POST', body: JSON.stringify({ email }) });
  },

  async resetPassword(token: string, password: string, code?: string) {
    return await request<{ reset: boolean }>('/auth/password/reset', { method: 'POST', body: JSON.stringify({ token, password, code }) });
  },

  async refresh(refreshToken: string) {
    return await request<{ user: User; accessToken: string; refreshToken: string; tokenType: string }>('/auth/refresh', { method: 'POST', body: JSON.stringify({ refreshToken }) });
  },

  async logout(refreshToken: string): Promise<void> {
    await request<void>('/auth/logout', { method: 'POST', body: JSON.stringify({ refreshToken }) });
    accessToken = null;
    this.disconnect();
  },

  async sessions() {
    return (
      await request<{ sessions: Array<{ id: string; userAgent: string | null; ipAddress: string | null; createdAt: string; lastUsedAt: string | null; expiresAt: string; current: boolean }> }>(
        '/auth/sessions',
      )
    ).sessions;
  },

  async revokeSession(sessionId: string) {
    return await request<{ revoked: boolean; current: boolean }>(`/auth/sessions/${encodeURIComponent(sessionId)}`, { method: 'DELETE' });
  },

  async passkeys() {
    return await request<{ passkeys: Array<{ id: string; label: string; deviceType: string; backedUp: boolean; createdAt: string; lastUsedAt: string | null }> }>('/auth/passkeys');
  },
  async passkeyRegistrationOptions(password: string, code: string | undefined, label: string) {
    return await request<PasskeyRegistrationOptions>('/auth/passkeys/register/options', { method: 'POST', body: JSON.stringify({ password, code, label }) });
  },
  async verifyPasskeyRegistration(response: Record<string, unknown>, label: string) {
    return await request<{ verified: boolean }>('/auth/passkeys/register/verify', { method: 'POST', body: JSON.stringify({ response, label }) });
  },
  async removePasskey(id: string) {
    return await request<{ removed: boolean }>(`/auth/passkeys/${encodeURIComponent(id)}`, { method: 'DELETE' });
  },
  async passkeyLoginOptions() {
    return await request<PasskeyLoginOptions>('/auth/passkeys/login/options', { method: 'POST', body: JSON.stringify({}) });
  },
  async verifyPasskeyLogin(response: Record<string, unknown>) {
    return await request<{ user?: User; accessToken?: string; refreshToken?: string; tokenType?: string; requiresTwoFactor?: boolean; challengeToken?: string }>('/auth/passkeys/login/verify', {
      method: 'POST',
      body: JSON.stringify({ response }),
    });
  },
  async trustedDevices() {
    return await request<{
      devices: Array<{
        id: string;
        label: string;
        trustedAt: string;
        lastSeenAt: string;
        sessionId: string;
        userAgent: string | null;
        ipAddress: string | null;
        sessionCreatedAt: string;
        sessionLastUsedAt: string | null;
        current: boolean;
      }>;
    }>('/auth/trusted-devices');
  },

  async trustCurrentDevice(label: string, password: string, code?: string) {
    return await request<{ device: { id: string; label: string; trustedAt: string; lastSeenAt: string } }>('/auth/trusted-devices/current', {
      method: 'POST',
      body: JSON.stringify({ label, password, code }),
    });
  },

  async revokeTrustedDevice(deviceId: string) {
    return await request<{ revoked: boolean }>('/auth/trusted-devices/' + encodeURIComponent(deviceId), { method: 'DELETE' });
  },

  async revokeAllSessions(password: string, code?: string) {
    return await request<{ revoked: number; currentSessionRevoked: boolean }>('/auth/sessions/revoke-all', { method: 'POST', body: JSON.stringify({ password, code }) });
  },

  async activateSecurityHold(password: string, code?: string, reason: 'suspicious_login' | 'device_lost' | 'account_compromised' = 'suspicious_login') {
    return await request<{ activated: boolean; revoked: number; currentSessionRevoked: boolean }>('/auth/security-hold/activate', { method: 'POST', body: JSON.stringify({ password, code, reason }) });
  },

  async revokeOtherSessions() {
    return await request<{ revoked: number }>('/auth/sessions/others', { method: 'DELETE' });
  },

  async me() {
    return (await request<{ user: User }>('/api/me')).user;
  },

  async userProfile(userId: string) {
    return (await request<{ user: User & { createdAt?: string } }>(`/api/users/${encodeURIComponent(userId)}`)).user;
  },

  async uploadAvatar(file: File) {
    const response = await fetch(`${apiUrl()}/api/me/avatar`, {
      method: 'POST',
      headers: {
        'Content-Type': file.type,
        ...(accessToken ? { Authorization: `Bearer ${accessToken}` } : {}),
      },
      body: file,
    });
    const body = (await response.json().catch(() => ({}))) as { user?: User; error?: string; message?: string };
    if (!response.ok || !body.user) {
      const error = new Error(body.message || body.error || `AVERON API error: ${response.status}`);
      Object.assign(error, { status: response.status });
      throw error;
    }
    return body.user;
  },

  async updateProfile(update: { username?: string; bio?: string; avatarUrl?: string | null; status?: 'online' | 'away' | 'busy' }) {
    return (await request<{ user: User }>('/api/me', { method: 'PATCH', body: JSON.stringify(update) })).user;
  },

  async searchUsers(q: string) {
    return (await request<{ users: User[] }>(`/api/users/search?q=${encodeURIComponent(q)}`)).users;
  },

  async adminReports(status?: 'open' | 'reviewing' | 'resolved' | 'dismissed') {
    const query = status ? `?status=${encodeURIComponent(status)}` : '';
    return (
      await request<{
        reports: Array<{
          id: string;
          reporterId: string;
          reporterUsername: string;
          targetUserId: string;
          targetUsername: string;
          directMessageId: string | null;
          category: string;
          description: string;
          reportedMessage: string | null;
          status: string;
          resolutionNote: string;
          createdAt: string;
        }>;
      }>(`/api/admin/reports${query}`)
    ).reports;
  },

  async reviewAdminReport(reportId: string, status: 'reviewing' | 'resolved' | 'dismissed', resolutionNote = '') {
    return await request<{ report: { id: string; status: string; reviewedAt: string; resolutionNote: string; targetUserId: string } }>(`/api/admin/reports/${encodeURIComponent(reportId)}`, {
      method: 'PATCH',
      body: JSON.stringify({ status, resolutionNote }),
    });
  },

  async myModerationRestrictions() {
    return (
      await request<{
        restrictions: Array<{
          id: string;
          type: string;
          reason: string;
          startsAt: string;
          expiresAt: string;
          revokedAt: string | null;
          appealId: string | null;
          appealStatus: string | null;
          appealReason: string | null;
          appealDecisionNote: string | null;
        }>;
      }>('/api/me/restrictions')
    ).restrictions;
  },

  async appealRestriction(restrictionId: string, reason: string) {
    return await request<{ appeal: { id: string; status: string; createdAt: string } }>(`/api/me/restrictions/${encodeURIComponent(restrictionId)}/appeal`, {
      method: 'POST',
      body: JSON.stringify({ reason }),
    });
  },

  async adminRestrictions(status: 'active' | 'all' = 'active') {
    return (
      await request<{ restrictions: Array<{ id: string; userId: string; username: string; type: string; reason: string; startsAt: string; expiresAt: string; revokedAt: string | null }> }>(
        `/api/admin/restrictions?status=${status}`,
      )
    ).restrictions;
  },

  async createMessagingRestriction(userId: string, reason: string, durationHours: number) {
    return await request<{ restriction: { id: string; userId: string; type: string; reason: string; startsAt: string; expiresAt: string } }>(
      `/api/admin/users/${encodeURIComponent(userId)}/restrictions`,
      { method: 'POST', body: JSON.stringify({ type: 'messaging', reason, durationHours }) },
    );
  },

  async revokeModerationRestriction(restrictionId: string, note = '') {
    return await request<{ revoked: boolean }>(`/api/admin/restrictions/${encodeURIComponent(restrictionId)}/revoke`, { method: 'PATCH', body: JSON.stringify({ note }) });
  },

  async moderationAppeals(status?: 'pending' | 'reviewing' | 'accepted' | 'rejected') {
    const query = status ? `?status=${status}` : '';
    return (
      await request<{
        appeals: Array<{
          id: string;
          restrictionId: string;
          appellantId: string;
          username: string;
          reason: string;
          status: string;
          decisionNote: string;
          createdAt: string;
          restrictionReason: string;
          restrictionExpiresAt: string;
        }>;
      }>(`/api/admin/appeals${query}`)
    ).appeals;
  },

  async decideModerationAppeal(appealId: string, status: 'reviewing' | 'accepted' | 'rejected', decisionNote = '') {
    return await request<{ appeal: { id: string; status: string; restrictionRevoked: boolean } }>(`/api/admin/appeals/${encodeURIComponent(appealId)}`, {
      method: 'PATCH',
      body: JSON.stringify({ status, decisionNote }),
    });
  },
  async submitReport(input: {
    targetUserId: string;
    category: 'harassment' | 'spam' | 'impersonation' | 'inappropriate_content' | 'threats' | 'other';
    description?: string;
    directMessageId?: string;
    serverId?: string;
    channelId?: string;
    communityMessageId?: string;
  }) {
    return await request<{ report: { id: string; status: string; createdAt: string } }>('/api/reports', {
      method: 'POST',
      body: JSON.stringify(input),
    });
  },

  async serverReports(serverId: string, status?: 'open' | 'reviewing' | 'resolved' | 'dismissed') {
    const query = status ? `?status=${encodeURIComponent(status)}` : '';
    return (
      await request<{
        reports: Array<{
          id: string;
          reporterId: string;
          reporterUsername: string;
          targetUserId: string;
          targetUsername: string;
          category: string;
          description: string;
          reportedMessage: string | null;
          status: string;
          resolutionNote: string;
          createdAt: string;
          communityMessageId?: string | null;
        }>;
      }>(`/api/servers/${encodeURIComponent(serverId)}/reports${query}`)
    ).reports;
  },

  async reviewServerReport(serverId: string, reportId: string, status: 'reviewing' | 'resolved' | 'dismissed', resolutionNote = '') {
    return await request<{ report: { id: string; status: string; reviewedAt: string; resolutionNote: string; targetUserId: string } }>(
      `/api/servers/${encodeURIComponent(serverId)}/reports/${encodeURIComponent(reportId)}`,
      { method: 'PATCH', body: JSON.stringify({ status, resolutionNote }) },
    );
  },

  async serverAuditLog(serverId: string, limit = 50) {
    return (
      await request<{
        entries: Array<{
          id: string;
          actorId: string | null;
          actorUsername: string | null;
          targetUserId: string | null;
          targetUsername: string | null;
          action: string;
          details: Record<string, unknown>;
          createdAt: string;
        }>;
      }>(`/api/servers/${encodeURIComponent(serverId)}/audit-log?limit=${limit}`)
    ).entries;
  },

  async privacySettings() {
    return await request<{ dmPrivacy: 'everyone' | 'friends' | 'nobody'; blockedUsers: Array<{ id: string; username: string; avatarUrl?: string | null; blockedAt: string }> }>('/api/privacy');
  },

  async updateDmPrivacy(dmPrivacy: 'everyone' | 'friends' | 'nobody') {
    return await request<{ dmPrivacy: 'everyone' | 'friends' | 'nobody' }>('/api/privacy', {
      method: 'PATCH',
      body: JSON.stringify({ dmPrivacy }),
    });
  },

  async blockUser(userId: string) {
    return await request<{ blocked: boolean }>(`/api/users/${encodeURIComponent(userId)}/block`, { method: 'POST' });
  },

  async unblockUser(userId: string) {
    return await request<{ unblocked: boolean }>(`/api/users/${encodeURIComponent(userId)}/block`, { method: 'DELETE' });
  },

  async friends() {
    return (await request<{ friends: User[] }>('/api/friends')).friends;
  },

  async friendRequests() {
    return (await request<{ requests: Array<{ id: string; senderId: string; receiverId: string; senderUsername: string; createdAt: string }> }>('/api/friend-requests')).requests;
  },

  async sendFriendRequest(userId: string) {
    return await request<{ request: { id: string; senderId: string; receiverId: string; createdAt: string } }>(`/api/friend-requests/${encodeURIComponent(userId)}`, { method: 'POST' });
  },

  async rejectFriendRequest(requestId: string) {
    return await request<{ rejected: boolean }>(`/api/friend-requests/${encodeURIComponent(requestId)}/reject`, { method: 'POST' });
  },

  async removeFriend(userId: string) {
    return await request<{ removed: boolean }>(`/api/friends/${encodeURIComponent(userId)}`, { method: 'DELETE' });
  },

  async acceptFriendRequest(requestId: string) {
    return await request<{ accepted: boolean }>(`/api/friend-requests/${encodeURIComponent(requestId)}/accept`, { method: 'POST' });
  },

  async servers() {
    return (await request<{ servers: Array<{ id: string; ownerId: string; name: string; description: string; visibility: string; createdAt: string; role: string; joinedAt: string }> }>('/api/servers')).servers;
  },

  async updateServer(serverId: string, input: { name?: string; description?: string; visibility?: 'public' | 'private' }) {
    return (
      await request<{ server: { id: string; name: string; description: string; visibility: string } }>(`/api/servers/${encodeURIComponent(serverId)}`, { method: 'PATCH', body: JSON.stringify(input) })
    ).server;
  },

  async updateChannel(serverId: string, channelId: string, input: { name?: string; description?: string; position?: number }) {
    return (
      await request<{ channel: { id: string; serverId: string; name: string; description: string; kind: 'text' | 'voice' | 'category'; position: number } }>(
        `/api/servers/${encodeURIComponent(serverId)}/channels/${encodeURIComponent(channelId)}`,
        { method: 'PATCH', body: JSON.stringify(input) },
      )
    ).channel;
  },

  async deleteChannel(serverId: string, channelId: string) {
    return await request<{ deleted: boolean }>(`/api/servers/${encodeURIComponent(serverId)}/channels/${encodeURIComponent(channelId)}`, { method: 'DELETE' });
  },

  async discoverServers(q = '') {
    return (await request<{ servers: Array<{ id: string; name: string; description: string; memberCount: number }> }>(`/api/servers/discover?q=${encodeURIComponent(q)}`)).servers;
  },

  async leaveServer(serverId: string) {
    return await request<{ left: boolean }>(`/api/servers/${encodeURIComponent(serverId)}/leave`, { method: 'DELETE' });
  },

  async joinServer(serverId: string) {
    return await request<{ joined: boolean }>(`/api/servers/${encodeURIComponent(serverId)}/join`, { method: 'POST' });
  },

  async createChannel(serverId: string, input: { name: string; description?: string; kind?: 'text' | 'voice' | 'category'; position?: number }) {
    return (
      await request<{ channel: { id: string; serverId: string; name: string; description: string; kind: 'text' | 'voice' | 'category'; position: number } }>(
        `/api/servers/${encodeURIComponent(serverId)}/channels`,
        { method: 'POST', body: JSON.stringify(input) },
      )
    ).channel;
  },

  async createServer(input: { name: string; description?: string; visibility?: 'public' | 'private' }) {
    return (
      await request<{ server: { id: string; name: string; description: string; visibility: string } }>('/api/servers', {
        method: 'POST',
        body: JSON.stringify(input),
      })
    ).server;
  },

  async serverMembers(serverId: string) {
    return (await request<{ members: Array<{ userId: string; username: string; avatarUrl?: string | null; role: string; joinedAt: string }> }>(`/api/servers/${encodeURIComponent(serverId)}/members`))
      .members;
  },

  async rolePermissions(serverId: string) {
    return await request<{ permissions: Record<'admin' | 'moderator' | 'member', Record<string, boolean>>; keys: string[] }>(`/api/servers/${encodeURIComponent(serverId)}/role-permissions`);
  },

  async updateRolePermissions(serverId: string, role: 'admin' | 'moderator' | 'member', permissions: Record<string, boolean>) {
    return await request<{ role: string; permissions: Record<string, boolean> }>(`/api/servers/${encodeURIComponent(serverId)}/role-permissions/${role}`, {
      method: 'PATCH',
      body: JSON.stringify(permissions),
    });
  },

  async transferOwnership(serverId: string, userId: string) {
    return await request<{ transferred: boolean; ownerId: string }>(`/api/servers/${encodeURIComponent(serverId)}/transfer-ownership`, { method: 'POST', body: JSON.stringify({ userId }) });
  },

  async updateMemberRole(serverId: string, userId: string, role: 'admin' | 'moderator' | 'member') {
    return (
      await request<{ member: { userId: string; role: string } }>(`/api/servers/${encodeURIComponent(serverId)}/members/${encodeURIComponent(userId)}/role`, {
        method: 'PATCH',
        body: JSON.stringify({ role }),
      })
    ).member;
  },

  async createInvite(serverId: string, options: { expiresInHours?: number | null; maxUses?: number | null } = {}) {
    return (
      await request<{ invite: { id: string; token: string; expiresAt: string | null; maxUses: number | null; createdAt: string } }>(`/api/servers/${encodeURIComponent(serverId)}/invites`, {
        method: 'POST',
        body: JSON.stringify(options),
      })
    ).invite;
  },

  async acceptInvite(token: string) {
    return await request<{ joined: boolean; serverId: string }>(`/api/invites/${encodeURIComponent(token)}/accept`, { method: 'POST' });
  },

  async kickMember(serverId: string, userId: string) {
    return await request<{ kicked: boolean }>(`/api/servers/${encodeURIComponent(serverId)}/members/${encodeURIComponent(userId)}/kick`, { method: 'POST' });
  },

  async banMember(serverId: string, userId: string, reason = '', durationHours: number | null = null) {
    return await request<{ banned: boolean; expiresAt: string | null }>(`/api/servers/${encodeURIComponent(serverId)}/members/${encodeURIComponent(userId)}/ban`, {
      method: 'POST',
      body: JSON.stringify({ reason, durationHours }),
    });
  },

  async serverBans(serverId: string) {
    return (await request<{ bans: Array<{ userId: string; username: string; reason: string; expiresAt: string | null; createdAt: string }> }>(`/api/servers/${encodeURIComponent(serverId)}/bans`))
      .bans;
  },

  async unbanMember(serverId: string, userId: string) {
    return await request<{ unbanned: boolean }>(`/api/servers/${encodeURIComponent(serverId)}/bans/${encodeURIComponent(userId)}`, { method: 'DELETE' });
  },

  async channels(serverId: string) {
    return (
      await request<{ channels: Array<{ id: string; serverId: string; name: string; description: string; kind: 'text' | 'voice' | 'category'; position: number; createdAt: string }> }>(
        `/api/servers/${encodeURIComponent(serverId)}/channels`,
      )
    ).channels;
  },

  async uploadChannelAttachment(serverId: string, channelId: string, file: File) {
    const response = await fetch(`${apiUrl()}/api/servers/${encodeURIComponent(serverId)}/channels/${encodeURIComponent(channelId)}/attachments`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/octet-stream',
        'X-File-Type': file.type,
        'X-File-Name': encodeURIComponent(file.name),
        ...(accessToken ? { Authorization: `Bearer ${accessToken}` } : {}),
      },
      body: file,
    });
    const body = (await response.json().catch(() => ({}))) as { attachment?: { id: string; originalName: string; mimeType: string; sizeBytes: number }; error?: string; message?: string };
    if (!response.ok || !body.attachment) throw new Error(body.message || body.error || `AVERON API error: ${response.status}`);
    return body.attachment;
  },

  async channelHistory(serverId: string, channelId: string, options: { limit?: number; page?: number; before?: string; since?: string; q?: string } = {}): Promise<Page<Message>> {
    const query = new URLSearchParams();
    if (options.limit) query.set('limit', String(options.limit));
    if (options.page) query.set('page', String(options.page));
    if (options.before) query.set('before', options.before);
    if (options.since) query.set('since', options.since);
    if (options.q) query.set('q', options.q);
    return await request<Page<Message>>(`/api/servers/${encodeURIComponent(serverId)}/channels/${encodeURIComponent(channelId)}/messages?${query}`);
  },

  async conversations() {
    return (
      await request<{
        conversations: Array<{
          userId: string;
          username: string;
          avatarUrl?: string | null;
          status: User['status'];
          lastMessage?: string | null;
          lastMessageAt?: string | null;
          lastMessageSenderId?: string | null;
          unreadCount: number;
        }>;
      }>('/api/conversations')
    ).conversations;
  },

  async directHistory(userId: string, options: { limit?: number; before?: string; q?: string } = {}): Promise<Page<Message>> {
    const query = new URLSearchParams();
    if (options.limit) query.set('limit', String(options.limit));
    if (options.before) query.set('before', options.before);
    if (options.q) query.set('q', options.q);
    return await request<Page<Message>>(`/api/messages/${encodeURIComponent(userId)}?${query}`);
  },

  async uploadDirectAttachment(userId: string, file: File) {
    const response = await fetch(`${apiUrl()}/api/messages/${encodeURIComponent(userId)}/attachments`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/octet-stream',
        'X-File-Type': file.type,
        'X-File-Name': encodeURIComponent(file.name),
        ...(accessToken ? { Authorization: `Bearer ${accessToken}` } : {}),
      },
      body: file,
    });
    const body = (await response.json().catch(() => ({}))) as { attachment?: { id: string; originalName: string; mimeType: string; sizeBytes: number }; error?: string; message?: string };
    if (!response.ok || !body.attachment) throw new Error(body.message || body.error || `AVERON API error: ${response.status}`);
    return body.attachment;
  },

  async downloadAttachment(attachmentId: string): Promise<Blob> {
    const response = await fetch(`${apiUrl()}/api/attachments/${encodeURIComponent(attachmentId)}`, { headers: accessToken ? { Authorization: `Bearer ${accessToken}` } : {} });
    if (!response.ok) throw new Error(`Не удалось скачать файл: ${response.status}`);
    return await response.blob();
  },

  async sendDirectMessage(userId: string, content: string) {
    return (
      await request<{ message: Message }>(`/api/messages/${encodeURIComponent(userId)}`, {
        method: 'POST',
        body: JSON.stringify({ content }),
      })
    ).message;
  },

  async editDirectMessage(messageId: string, content: string) {
    return (
      await request<{ message: Message }>(`/api/messages/${encodeURIComponent(messageId)}`, {
        method: 'PATCH',
        body: JSON.stringify({ content }),
      })
    ).message;
  },

  async deleteDirectMessage(messageId: string) {
    return await request<{ message: Message }>(`/api/messages/${encodeURIComponent(messageId)}`, { method: 'DELETE' });
  },

  async checkExternalLink(url: string) {
    return await request<{ allowed: boolean; warning: boolean; normalizedUrl: string | null; hostname: string | null; reasons: string[] }>('/api/link-safety/check', {
      method: 'POST',
      body: JSON.stringify({ url }),
    });
  },

  async securityNotifications(limit = 50) {
    return await request<{
      events: Array<{
        id: string;
        eventType: string;
        ipAddress: string | null;
        userAgent: string | null;
        details: Record<string, unknown>;
        createdAt: string;
        readAt: string | null;
      }>;
      unreadCount: number;
    }>(`/auth/security/notifications?limit=${limit}`);
  },

  async markSecurityNotificationRead(eventId: string) {
    return await request<{ event: { id: string; readAt: string } }>(`/auth/security/notifications/${encodeURIComponent(eventId)}/read`, { method: 'PATCH' });
  },

  async markAllSecurityNotificationsRead() {
    return await request<{ markedRead: number }>('/auth/security/notifications/read-all', { method: 'PATCH' });
  },

  async securityNotificationPreferences() {
    return await request<{
      preferences: {
        emailEnabled: boolean;
        newDevice: boolean;
        passwordChanges: boolean;
        emailChanges: boolean;
        suspiciousActivity: boolean;
      };
    }>('/auth/security/notification-preferences');
  },

  async updateSecurityNotificationPreferences(preferences: { emailEnabled: boolean; newDevice: boolean; passwordChanges: boolean; emailChanges: boolean; suspiciousActivity: boolean }) {
    return await request<{ preferences: typeof preferences }>('/auth/security/notification-preferences', {
      method: 'PATCH',
      body: JSON.stringify(preferences),
    });
  },

  async notifications(limit = 30) {
    return await request<{
      notifications: Array<{
        id: string;
        kind: 'direct_message' | 'friend_request' | 'friend_accepted' | 'security_alert';
        title: string;
        body: string;
        resourceId?: string | null;
        createdAt: string;
        readAt?: string | null;
        actorId?: string | null;
        actorUsername?: string | null;
        actorAvatarUrl?: string | null;
      }>;
      unreadCount: number;
    }>(`/api/notifications?limit=${limit}`);
  },

  async adminSecurityAlerts(limit = 50, includeReviewed = false) {
    return await request<{
      events: Array<{
        id: string;
        signalType: string;
        riskPoints: number;
        details: Record<string, unknown>;
        createdAt: string;
        reviewedAt: string | null;
        actorUsername: string | null;
        subjectUsername: string | null;
        communityName: string | null;
      }>;
      scoreMeaning: string;
    }>(`/api/admin/security-alerts?limit=${limit}&includeReviewed=${includeReviewed}`);
  },

  async reviewSecurityAlert(eventId: string) {
    return await request<{ reviewed: boolean; event: { id: string; signalType: string } }>(`/api/admin/suspicious-activity/${encodeURIComponent(eventId)}/review`, { method: 'PATCH' });
  },

  async markNotificationRead(notificationId: string) {
    return await request<{ notification: { id: string; readAt: string } }>(`/api/notifications/${encodeURIComponent(notificationId)}/read`, { method: 'PATCH' });
  },

  async markAllNotificationsRead() {
    return await request<{ markedRead: number }>('/api/notifications/read-all', { method: 'PATCH' });
  },

  async restoreSession(refreshToken: string) {
    const session = await this.refresh(refreshToken);
    this.setAccessToken(session.accessToken);
    return session;
  },

  async currentUser() {
    return await this.me();
  },

  async deleteAccount(password: string, code?: string) {
    return await request<{ deleted: boolean }>('/auth/account', {
      method: 'DELETE',
      body: JSON.stringify({ password, code }),
    });
  },

  async requestLogout(refreshToken: string | null) {
    try {
      if (refreshToken) await this.logout(refreshToken);
    } finally {
      this.setAccessToken(null);
      this.disconnect();
    }
  },

  connect(): Socket {
    if (!accessToken) throw new Error('Sign in to AVERON before connecting realtime');
    const endpoint = Env.get().AVERON_WS_URL.trim();
    if (!endpoint) throw new Error('AVERON_WS_URL is not configured');
    this.disconnect();
    realtime = io(endpoint, {
      transports: ['websocket'],
      reconnection: true,
      reconnectionDelay: 1000,
      reconnectionDelayMax: 20000,
      timeout: 10000,
      auth: { token: accessToken },
    });
    realtime.on('averon:session:revoked', () => {
      accessToken = null;
      const revokedSocket = realtime;
      realtime = null;
      revokedSocket?.disconnect();

      // The session layer clears the AVERON refresh token and remembered user ID.
      // Disconnecting this socket also prevents Socket.IO from reconnecting with stale credentials.
      void Promise.resolve(sessionRevokedHandler?.()).finally(() => {
        if (typeof window !== 'undefined') window.location.href = '/auth';
      });
    });
    return realtime;
  },

  socket(): Socket | null {
    return realtime;
  },

  joinChannel(serverId: string, channelId: string): Promise<void> {
    return emitRealtime<void>('averon:channel:join', { serverId, channelId }).then(() => undefined);
  },

  sendChannelMessage(serverId: string, channelId: string, content: string): Promise<Message | undefined> {
    return emitRealtime<Message>('averon:message:send', { serverId, channelId, content });
  },

  editChannelMessage(serverId: string, channelId: string, messageId: string, content: string): Promise<Message | undefined> {
    return emitRealtime<Message>('averon:message:edit', { serverId, channelId, messageId, content });
  },

  deleteChannelMessage(serverId: string, channelId: string, messageId: string): Promise<void> {
    return emitRealtime<void>('averon:message:delete', { serverId, channelId, messageId }).then(() => undefined);
  },

  sendRealtimeDirectMessage(recipientId: string, content: string, attachmentId?: string): Promise<Message | undefined> {
    return emitRealtime<Message>('averon:dm:send', { recipientId, content, attachmentId });
  },

  markDirectMessagesRead(senderId: string): Promise<void> {
    return emitRealtime<void>('averon:dm:read', { senderId }).then(() => undefined);
  },

  disconnect(): void {
    realtime?.disconnect();
    realtime = null;
  },
};
