'use client';

import { useEffect, useState } from 'react';
import type { ReactNode } from 'react';
import { useRouter } from 'next/navigation';
import { TOKEN_STORAGE_KEY } from '@/lib/api/client';

// Клиентская защита маршрутов: без токена перенаправляет на /login.
// Токен хранится в localStorage, поэтому проверка выполняется на клиенте;
// серверные эндпоинты всё равно проверяют подпись и срок действия токена.
export function AuthGuard({ children }: { children: ReactNode }) {
  const router = useRouter();
  const [checked, setChecked] = useState(false);
  const [hasToken, setHasToken] = useState(false);

  useEffect(() => {
    const token = window.localStorage.getItem(TOKEN_STORAGE_KEY);
    if (!token) {
      router.replace('/login');
      setChecked(true);
      return;
    }
    setHasToken(true);
    setChecked(true);
  }, [router]);

  if (!checked || !hasToken) {
    return (
      <div className="flex h-screen items-center justify-center bg-gray-50 dark:bg-gray-900">
        <div className="h-8 w-8 animate-spin rounded-full border-2 border-primary-500 border-t-transparent" />
      </div>
    );
  }

  return <>{children}</>;
}
