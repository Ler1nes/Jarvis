'use client';

import { useRouter } from 'next/navigation';
import { ArrowLeft, RefreshCw, ShieldAlert } from 'lucide-react';
import { useIncident } from '@/hooks/use-incidents';
import { Card, CardHeader, CardContent } from '@/components/ui/card/card';
import { Badge } from '@/components/ui/badge/badge';
import { Button } from '@/components/ui/button/button';

const statusLabels: Record<string, string> = {
  new: 'Новый',
  triage: 'Сортировка',
  investigation: 'Расследование',
  containment: 'Локализация',
  closed: 'Закрыт',
};

interface IncidentDetailProps {
  incidentId: string;
}

export function IncidentDetail({ incidentId }: IncidentDetailProps) {
  const router = useRouter();
  const { data: incident, isLoading, isError, refetch } = useIncident(incidentId);

  return (
    <div className="p-6">
      <Button variant="ghost" size="sm" className="mb-4" onClick={() => router.push('/incidents')}>
        <span className="inline-flex items-center gap-2">
          <ArrowLeft className="w-4 h-4" />
          К списку инцидентов
        </span>
      </Button>

      {isLoading && (
        <Card>
          <CardContent className="p-6">
            <div className="animate-pulse space-y-4">
              <div className="h-7 w-1/3 rounded bg-gray-200 dark:bg-gray-700" />
              <div className="h-4 w-2/3 rounded bg-gray-200 dark:bg-gray-700" />
              <div className="h-24 rounded bg-gray-200 dark:bg-gray-700" />
            </div>
          </CardContent>
        </Card>
      )}

      {isError && (
        <Card>
          <CardContent className="p-6 flex flex-col items-start gap-4">
            <p className="text-sm text-danger-500">Не удалось загрузить инцидент {incidentId}.</p>
            <Button variant="secondary" size="sm" onClick={() => refetch()}>
              <span className="inline-flex items-center gap-2">
                <RefreshCw className="w-4 h-4" />
                Повторить
              </span>
            </Button>
          </CardContent>
        </Card>
      )}

      {!isLoading && !isError && !incident && (
        <Card>
          <CardContent className="p-6">
            <p className="text-sm text-gray-500 dark:text-gray-400">Инцидент не найден.</p>
          </CardContent>
        </Card>
      )}

      {incident && (
        <div className="space-y-6">
          <Card>
            <CardHeader className="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
              <div className="flex items-start gap-4">
                <span className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl bg-danger-500/10 text-danger-500">
                  <ShieldAlert className="h-6 w-6" />
                </span>
                <div>
                  <p className="text-sm font-medium text-primary-500">{incident.id}</p>
                  <h1 className="mt-1 text-2xl font-bold">{incident.title}</h1>
                </div>
              </div>
              <div className="flex items-center gap-2">
                <Badge variant={incident.severity}>{incident.severity}</Badge>
                <Badge variant="outline">
                  {statusLabels[incident.status] ?? incident.status}
                </Badge>
              </div>
            </CardHeader>
            <CardContent>
              <p className="text-sm leading-relaxed text-gray-600 dark:text-gray-300">
                {incident.description}
              </p>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <h2 className="text-lg font-semibold">Сведения об инциденте</h2>
            </CardHeader>
            <CardContent>
              <dl className="grid grid-cols-1 gap-6 sm:grid-cols-2 lg:grid-cols-4">
                <div>
                  <dt className="text-xs font-medium uppercase text-gray-500">Тип</dt>
                  <dd className="mt-1 text-sm text-gray-900 dark:text-white">{incident.type}</dd>
                </div>
                <div>
                  <dt className="text-xs font-medium uppercase text-gray-500">Исполнитель</dt>
                  <dd className="mt-1 text-sm text-gray-900 dark:text-white">
                    {incident.assignee ?? 'Не назначен'}
                  </dd>
                </div>
                <div>
                  <dt className="text-xs font-medium uppercase text-gray-500">Создан</dt>
                  <dd className="mt-1 text-sm text-gray-900 dark:text-white">{incident.created}</dd>
                </div>
                <div>
                  <dt className="text-xs font-medium uppercase text-gray-500">Обновлён</dt>
                  <dd className="mt-1 text-sm text-gray-900 dark:text-white">{incident.updated}</dd>
                </div>
              </dl>
            </CardContent>
          </Card>
        </div>
      )}
    </div>
  );
}
