'use client';

import Link from 'next/link';
import { usePathname } from 'next/navigation';
import {
  Activity,
  AlertTriangle,
  BarChart3,
  Bot,
  LayoutDashboard,
  Search,
  Server,
  Settings,
  Shield,
  Zap,
} from 'lucide-react';
import { cn } from '@/lib/utils/cn';

const menuItems = [
  { icon: LayoutDashboard, label: 'Dashboard', href: '/dashboard' },
  { icon: AlertTriangle, label: 'Инциденты', href: '/incidents' },
  { icon: Shield, label: 'Угрозы', href: '/threats' },
  { icon: BarChart3, label: 'Аналитика', href: '/analytics' },
  { icon: Server, label: 'Активы', href: '/assets' },
  { icon: Zap, label: 'Реагирование', href: '/response' },
  { icon: Activity, label: 'Разведка', href: '/intel' },
  { icon: Search, label: 'Поиск', href: '/search' },
  { icon: Bot, label: 'AI Assistant', href: '/ai-assistant' },
  { icon: Settings, label: 'Настройки', href: '/settings' },
];

export function Sidebar() {
  const pathname = usePathname();

  return (
    <aside className="w-64 shrink-0 bg-white dark:bg-gray-800 border-r border-gray-200 dark:border-gray-700">
      <div className="p-6">
        <Link href="/dashboard" className="text-2xl font-bold text-primary-500">
          Jarvis
        </Link>
      </div>
      <nav className="px-4 pb-6">
        {menuItems.map((item) => {
          const Icon = item.icon;
          const isActive = pathname === item.href || pathname?.startsWith(`${item.href}/`);

          return (
            <Link
              key={item.href}
              href={item.href}
              className={cn(
                'flex items-center gap-3 px-4 py-3 rounded-lg mb-1 transition-colors',
                isActive
                  ? 'bg-primary-500 text-white'
                  : 'text-gray-700 dark:text-gray-300 hover:bg-gray-100 dark:hover:bg-gray-700'
              )}
            >
              <Icon className="w-5 h-5" />
              <span>{item.label}</span>
            </Link>
          );
        })}
      </nav>
    </aside>
  );
}
