import { notFound } from 'next/navigation';
import { Construction } from 'lucide-react';
import { DashboardHeader } from '@/components/layout/header/header';
import { Sidebar } from '@/components/layout/sidebar/sidebar';
import { Card, CardContent } from '@/components/ui/card/card';
import { AuthGuard } from '@/components/auth/auth-guard';

const sections: Record<string, { title: string; description: string }> = {
  analytics: {
    title: 'Аналитика',
    description: 'Сводные отчёты по инцидентам, трендам и эффективности реагирования.',
  },
  assets: {
    title: 'Активы',
    description: 'Инвентаризация хостов, сервисов и учётных записей с оценкой риска.',
  },
  response: {
    title: 'Реагирование',
    description: 'Плейбуки автоматического реагирования и журнал выполненных действий.',
  },
  intel: {
    title: 'Разведка',
    description: 'Threat intelligence: индикаторы компрометации, CVE и мониторинг утечек.',
  },
  search: {
    title: 'Поиск',
    description: 'Полнотекстовый поиск по событиям, инцидентам и логам.',
  },
  'ai-assistant': {
    title: 'AI Assistant',
    description: 'Помощник на базе LLM для анализа инцидентов и расследований.',
  },
  settings: {
    title: 'Настройки',
    description: 'Пользователи, роли, интеграции и параметры платформы.',
  },
};

export default function SectionPage({ params }: { params: { section: string } }) {
  const section = sections[params.section];

  if (!section) {
    notFound();
  }

  return (
    <AuthGuard>
      <div className="flex h-screen bg-gray-50 dark:bg-gray-900">
        <Sidebar />
        <div className="flex-1 flex flex-col overflow-hidden">
          <DashboardHeader />
          <main className="flex-1 overflow-y-auto p-6">
            <h1 className="text-2xl font-bold mb-6">{section.title}</h1>
            <Card>
              <CardContent className="p-10 flex flex-col items-center text-center">
                <span className="mb-4 flex h-14 w-14 items-center justify-center rounded-2xl bg-primary-500/10 text-primary-500">
                  <Construction className="h-7 w-7" />
                </span>
                <h2 className="text-lg font-semibold">Раздел в разработке</h2>
                <p className="mt-2 max-w-md text-sm text-gray-500 dark:text-gray-400">
                  {section.description}
                </p>
              </CardContent>
            </Card>
          </main>
        </div>
      </div>
    </AuthGuard>
  );
}
