'use client';

import { useEffect, useState } from 'react';
import { useRouter } from 'next/navigation';
import { Bell, LogOut, Search, User } from 'lucide-react';
import { Input } from '@/components/ui/input/input';
import { api, TOKEN_STORAGE_KEY, type AuthUser } from '@/lib/api/client';

const roleLabels: Record<string, string> = {
  admin: 'Администратор',
  analyst: 'Аналитик',
  viewer: 'Наблюдатель',
  auditor: 'Аудитор',
};

export function DashboardHeader() {
  const router = useRouter();
  const [user, setUser] = useState<AuthUser | null>(null);

  useEffect(() => {
    let cancelled = false;
    api.auth
      .me()
      .then((profile) => {
        if (!cancelled) setUser(profile);
      })
      .catch(() => {
        // 401 обрабатывается интерцептором (очистка токена и редирект на /login)
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const handleLogout = async () => {
    await api.auth.logout();
    localStorage.removeItem(TOKEN_STORAGE_KEY);
    router.replace('/login');
  };

  return (
    <header className="h-16 border-b border-gray-200 dark:border-gray-700 bg-white dark:bg-gray-800 px-6 flex items-center justify-between">
      <div className="flex-1 max-w-2xl">
        <div className="relative">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-5 h-5 text-gray-400" />
          <Input
            placeholder="Поиск инцидентов, угроз, активов..."
            className="pl-10"
          />
        </div>
      </div>

      <div className="flex items-center gap-4">
        <button
          type="button"
          aria-label="Уведомления"
          className="relative p-2 text-gray-600 dark:text-gray-300 hover:bg-gray-100 dark:hover:bg-gray-700 rounded-lg"
        >
          <Bell className="w-5 h-5" />
          <span className="absolute top-1 right-1 w-2 h-2 bg-danger-500 rounded-full"></span>
        </button>

        <div className="flex items-center gap-2 p-2 text-gray-600 dark:text-gray-300">
          <User className="w-5 h-5" />
          <span>{user?.name ?? 'Пользователь'}</span>
          {user?.role && (
            <span className="text-xs text-gray-400">({roleLabels[user.role] ?? user.role})</span>
          )}
        </div>

        <button
          type="button"
          onClick={handleLogout}
          aria-label="Выйти"
          title="Выйти"
          className="flex items-center gap-2 p-2 text-gray-600 dark:text-gray-300 hover:bg-gray-100 dark:hover:bg-gray-700 rounded-lg"
        >
          <LogOut className="w-5 h-5" />
        </button>
      </div>
    </header>
  );
}
