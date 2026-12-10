import { modules } from '@/main/modules';
import { averon } from '@/services/averon';

export type AveronSessionUser = {
  id: string;
  username: string;
  email?: string;
  bio?: string;
  avatarUrl?: string | null;
  status: 'online' | 'away' | 'busy' | 'offline';
  lastSeenAt?: string;
};

function decodeBase64Url(value: string): ArrayBuffer {
  const base64 = value.replace(/-/g, '+').replace(/_/g, '/');
  const binary = atob(base64 + '='.repeat((4 - (base64.length % 4)) % 4));
  return Uint8Array.from(binary, (char) => char.charCodeAt(0)).buffer;
}
function rememberUserId(user: AveronSessionUser): void {
  if (typeof window !== 'undefined') window.localStorage.setItem('user-id', user.id);
}

function clearRememberedUserId(): void {
  if (typeof window !== 'undefined') window.localStorage.removeItem('user-id');
}

// A server-side revocation must invalidate every client-side AVERON credential.
averon.setSessionRevokedHandler(async () => {
  try {
    await modules.default.clearAveronRefreshToken();
  } finally {
    clearRememberedUserId();
  }
});

function encodeBase64Url(value: ArrayBuffer): string {
  const bytes = new Uint8Array(value);
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).split('+').join('-').split('/').join('_').replace(/=+$/, '');
}

export const averonSession = {
  async signIn(email: string, password: string): Promise<AveronSessionUser | { requiresTwoFactor: true; challengeToken: string }> {
    const session = await averon.login({ email: email.trim(), password });
    if (session.requiresTwoFactor && session.challengeToken) {
      return { requiresTwoFactor: true, challengeToken: session.challengeToken };
    }
    if (!session.accessToken || !session.refreshToken || !session.user) throw new Error('Сервер вернул неполный ответ авторизации.');
    averon.setAccessToken(session.accessToken);
    await modules.default.saveAveronRefreshToken(session.refreshToken);
    averon.connect();
    rememberUserId(session.user);
    return session.user;
  },

  async signInWithPasskey(): Promise<AveronSessionUser | { requiresTwoFactor: true; challengeToken: string }> {
    const options = await averon.passkeyLoginOptions();
    const publicKey: PublicKeyCredentialRequestOptions = {
      ...options,
      challenge: decodeBase64Url(options.challenge),
      allowCredentials: options.allowCredentials?.map((item: { id: string; type: 'public-key'; transports?: AuthenticatorTransport[] }) => ({ ...item, id: decodeBase64Url(item.id) })),
    };
    const credential = (await navigator.credentials.get({ publicKey })) as PublicKeyCredential | null;
    if (!credential) throw new Error('Вход по Passkey отменён.');
    const response = credential.response as AuthenticatorAssertionResponse;
    const result = await averon.verifyPasskeyLogin({
      id: credential.id,
      rawId: encodeBase64Url(credential.rawId),
      type: credential.type,
      authenticatorAttachment: credential.authenticatorAttachment,
      response: {
        clientDataJSON: encodeBase64Url(response.clientDataJSON),
        authenticatorData: encodeBase64Url(response.authenticatorData),
        signature: encodeBase64Url(response.signature),
        userHandle: response.userHandle ? encodeBase64Url(response.userHandle) : null,
      },
      clientExtensionResults: credential.getClientExtensionResults(),
    });
    if (result.requiresTwoFactor && result.challengeToken) return { requiresTwoFactor: true, challengeToken: result.challengeToken };
    if (!result.accessToken || !result.refreshToken || !result.user) throw new Error('Сервер вернул неполный ответ авторизации.');
    averon.setAccessToken(result.accessToken);
    await modules.default.saveAveronRefreshToken(result.refreshToken);
    averon.connect();
    rememberUserId(result.user);
    return result.user;
  },

  async completeTwoFactorSignIn(challengeToken: string, code: string): Promise<AveronSessionUser> {
    const session = await averon.verifyTwoFactorLogin(challengeToken, code.trim());
    averon.setAccessToken(session.accessToken);
    await modules.default.saveAveronRefreshToken(session.refreshToken);
    averon.connect();
    rememberUserId(session.user);
    return session.user;
  },

  async signUp(input: { username: string; email: string; password: string; website?: string }): Promise<AveronSessionUser> {
    const session = await averon.register({
      username: input.username.trim(),
      email: input.email.trim(),
      password: input.password,
      website: input.website,
    });
    averon.setAccessToken(session.accessToken);
    await modules.default.saveAveronRefreshToken(session.refreshToken);
    averon.connect();
    const user = await averon.currentUser();
    rememberUserId(user);
    return user;
  },

  async restore(): Promise<AveronSessionUser | null> {
    const refreshToken = await modules.default.getAveronRefreshToken();
    if (!refreshToken) return null;

    try {
      const session = await averon.restoreSession(refreshToken);
      await modules.default.saveAveronRefreshToken(session.refreshToken);
      averon.connect();
      rememberUserId(session.user);
      return session.user;
    } catch (error) {
      const status = error instanceof Error ? (error as Error & { status?: number }).status : undefined;
      if (status === 401 || status === 403) {
        await modules.default.clearAveronRefreshToken();
        averon.setAccessToken(null);
        averon.disconnect();
        clearRememberedUserId();
        return null;
      }
      throw error;
    }
  },

  async deleteAccount(password: string, code?: string): Promise<void> {
    const result = await averon.deleteAccount(password, code);
    if (!result.deleted) throw new Error('Сервер не подтвердил удаление аккаунта.');

    try {
      await modules.default.clearAveronRefreshToken();
    } finally {
      averon.setAccessToken(null);
      averon.disconnect();
      clearRememberedUserId();
    }
  },

  async signOut(): Promise<void> {
    const refreshToken = await modules.default.getAveronRefreshToken();
    try {
      await averon.requestLogout(refreshToken);
    } finally {
      await modules.default.clearAveronRefreshToken();
      clearRememberedUserId();
    }
  },

  async currentUser(): Promise<AveronSessionUser> {
    return await averon.currentUser();
  },
};
