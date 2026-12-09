import type { Metadata } from 'next';
import { Geist, Geist_Mono } from 'next/font/google';

import Providers from './provider';

import '@/globals.css';

const geistSans = Geist({
  variable: '--font-geist-sans',
  subsets: ['latin'],
});

const geistMono = Geist_Mono({
  variable: '--font-geist-mono',
  subsets: ['latin'],
});

export const metadata: Metadata = {
  title: 'AVERON',
  description: 'AVERON — voice and community',
  icons: {
    icon: [{ url: '/averon-icon.svg', type: 'image/svg+xml' }],
    shortcut: ['/averon-icon.svg'],
    apple: ['/averon-icon.svg'],
  },
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>): React.JSX.Element {
  return (
    <html lang="ru">
      <body className={`${geistSans.variable} ${geistMono.variable} antialiased`}>
        <Providers>{children}</Providers>
      </body>
    </html>
  );
}
