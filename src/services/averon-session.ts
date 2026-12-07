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
    return session.user;
  },

  async completeTwoFactorSignIn(challengeToken: string, code: string): Promise<AveronSessionUser> {
    const session = await averon.verifyTwoFactorLogin(challengeToken, code.trim());
    averon.setAccessToken(session.accessToken);
    await modules.default.saveAveronRefreshToken(session.refreshToken);
    averon.connect();
    return session.user;
  },

  async signUp(input: { username: string; email: string; password: string }): Promise<AveronSessionUser> {
    const session = await averon.register({
      username: input.username.trim(),
      email: input.email.trim(),
      password: input.password,
    });
    averon.setAccessToken(session.accessToken);
    await modules.default.saveAveronRefreshToken(session.refreshToken);
    averon.connect();
    return await averon.currentUser();
  },

  async restore(): Promise<AveronSessionUser | null> {
    const refreshToken = await modules.default.getAveronRefreshToken();
    if (!refreshToken) return null;

    try {
      const session = await averon.restoreSession(refreshToken);
      await modules.default.saveAveronRefreshToken(session.refreshToken);
      averon.connect();
      return session.user;
    } catch (error) {
      const status = error instanceof Error ? (error as Error & { status?: number }).status : undefined;
      if (status === 401 || status === 403) {
        await modules.default.clearAveronRefreshToken();
        averon.setAccessToken(null);
        averon.disconnect();
        return null;
      }
      throw error;
    }
  },

  async signOut(): Promise<void> {
    const refreshToken = await modules.default.getAveronRefreshToken();
    try {
      await averon.requestLogout(refreshToken);
    } finally {
      await modules.default.clearAveronRefreshToken();
    }
  },

  async currentUser(): Promise<AveronSessionUser> {
    return await averon.currentUser();
  },
};
