'use client';

import { useMemo, useState } from 'react';
import { ExternalLink, RefreshCw, Search, ShieldAlert } from 'lucide-react';
import { AuthGuard } from '@/components/auth/auth-guard';
import { DashboardHeader } from '@/components/layout/header/header';
import { Sidebar } from '@/components/layout/sidebar/sidebar';
import { Card, CardContent } from '@/components/ui/card/card';
import { Badge } from '@/components/ui/badge/badge';
import { Button } from '@/components/ui/button/button';
import { Input } from '@/components/ui/input/input';
import { useThreatStats, useThreats } from '@/hooks/use-threats';
import type { ThreatSeverity } from '@/types/threat';

const severityOptions: Array<{ value: ThreatSeverity; label: string }> = [
  { value: 'critical', label: 'Критический' },
  { value: 'high', label: 'Высокий' },
  { value: 'medium', label: 'Средний' },
  { value: 'low', label: 'Низкий' },
];

const MAX_ROWS = 200;

function formatDate(value?: string | null) {
  if (!value) return '—';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toLocaleString('ru-RU');
}

export default function ThreatsPage() {
  const [search, setSearch] = useState('');
  const [severity, setSeverity] = useState('');
  const [source, setSource] = useState('');

  const filters = useMemo(
    () => ({
      search: search.trim() || undefined,
      severity: severity || undefined,
      source: source || undefined,
      limit: 2000,
    }),
    [search, severity, source]
  );

  const { data: threats, isLoading, isError, isFetching, refetch } = useThreats(filters);
  const { data: stats } = useThreatStats();

  const rows = threats ?? [];
  const visibleRows = rows.slice(0, MAX_ROWS);
  const sources = Object.keys(stats?.bySource ?? {}).sort();

  return (
    <AuthGuard>
      <div className="flex h-screen bg-gray-50 dark:bg-gray-900">
        <Sidebar />
        <div className="flex-1 flex flex-col overflow-hidden">
          <DashboardHeader />
          <main className="flex-1 overflow-y-auto p-6">
            <div className="mb-6 flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
              <div>
                <h1 className="text-2xl font-bold">Угрозы</h1>
                <p className="mt-1 text-sm text-gray-500 dark:text-gray-400">
                  Глобальные фиды threat intelligence, загруженные в{' '}
                  <code className="rounded bg-gray-100 px-1 py-0.5 text-xs dark:bg-gray-800">
                    Jarvis/data/threat-intel
                  </code>
                  {stats?.generated_at && (
                    <> · обновлено {formatDate(stats.generated_at)}</>
                  )}
                </p>
              </div>
              <Button variant="secondary" size="sm" onClick={() => refetch()} disabled={isFetching}>
                <span className="inline-flex items-center gap-2">
                  <RefreshCw className={`h-4 w-4 ${isFetching ? 'animate-spin' : ''}`} />
                  Обновить
                </span>
              </Button>
            </div>

            <div className="mb-6 grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
              <Card>
                <CardContent className="p-5">
                  <p className="text-sm text-gray-500 dark:text-gray-400">Всего записей</p>
                  <p className="mt-2 text-2xl font-bold">{stats?.total ?? '—'}</p>
                </CardContent>
              </Card>
              <Card>
                <CardContent className="p-5">
                  <p className="text-sm text-gray-500 dark:text-gray-400">Критические</p>
                  <p className="mt-2 text-2xl font-bold text-danger-500">
                    {stats?.bySeverity?.critical ?? '—'}
                  </p>
                </CardContent>
              </Card>
              <Card>
                <CardContent className="p-5">
                  <p className="text-sm text-gray-500 dark:text-gray-400">Высокие</p>
                  <p className="mt-2 text-2xl font-bold text-warning-500">
                    {stats?.bySeverity?.high ?? '—'}
                  </p>
                </CardContent>
              </Card>
              <Card>
                <CardContent className="p-5">
                  <p className="text-sm text-gray-500 dark:text-gray-400">Источники</p>
                  <p className="mt-2 text-2xl font-bold">{sources.length || '—'}</p>
                  <p className="mt-1 truncate text-xs text-gray-500 dark:text-gray-400">
                    {sources.join(', ') || 'нет данных'}
                  </p>
                </CardContent>
              </Card>
            </div>

            <Card className="mb-6">
              <CardContent className="p-4">
                <div className="grid grid-cols-1 gap-3 md:grid-cols-[1fr_200px_200px_auto]">
                  <div className="relative">
                    <Search className="absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-gray-400" />
                    <Input
                      value={search}
                      onChange={(event) => setSearch(event.target.value)}
                      placeholder="Поиск по названию, описанию, CVE..."
                      className="pl-9"
                      maxLength={200}
                    />
                  </div>
                  <select
                    value={severity}
                    onChange={(event) => setSeverity(event.target.value)}
                    className="h-10 rounded-lg border border-gray-300 bg-white px-3 text-sm text-gray-900 dark:border-gray-600 dark:bg-gray-800 dark:text-white"
                    aria-label="Уровень критичности"
                  >
                    <option value="">Все уровни</option>
                    {severityOptions.map((option) => (
                      <option key={option.value} value={option.value}>
                        {option.label}
                      </option>
                    ))}
                  </select>
                  <select
                    value={source}
                    onChange={(event) => setSource(event.target.value)}
                    className="h-10 rounded-lg border border-gray-300 bg-white px-3 text-sm text-gray-900 dark:border-gray-600 dark:bg-gray-800 dark:text-white"
                    aria-label="Источник"
                  >
                    <option value="">Все источники</option>
                    {sources.map((item) => (
                      <option key={item} value={item}>
                        {item}
                      </option>
                    ))}
                  </select>
                  <Button
                    variant="ghost"
                    onClick={() => {
                      setSearch('');
                      setSeverity('');
                      setSource('');
                    }}
                  >
                    Сбросить
                  </Button>
                </div>
              </CardContent>
            </Card>

            {isError && (
              <Card>
                <CardContent className="p-6 flex flex-col items-start gap-4">
                  <p className="text-sm text-danger-500">Не удалось загрузить угрозы.</p>
                  <Button variant="secondary" size="sm" onClick={() => refetch()}>
                    Повторить
                  </Button>
                </CardContent>
              </Card>
            )}

            {!isError && (
              <Card>
                <CardContent className="overflow-x-auto p-0">
                  <table className="w-full">
                    <thead className="border-b bg-gray-50 dark:bg-gray-800">
                      <tr>
                        <th className="px-6 py-3 text-left text-xs font-medium uppercase text-gray-500">Угроза</th>
                        <th className="px-6 py-3 text-left text-xs font-medium uppercase text-gray-500">Тип</th>
                        <th className="px-6 py-3 text-left text-xs font-medium uppercase text-gray-500">Severity</th>
                        <th className="px-6 py-3 text-left text-xs font-medium uppercase text-gray-500">Источник</th>
                        <th className="px-6 py-3 text-left text-xs font-medium uppercase text-gray-500">CVE / страна</th>
                        <th className="px-6 py-3 text-left text-xs font-medium uppercase text-gray-500">Обнаружено</th>
                        <th className="px-6 py-3 text-left text-xs font-medium uppercase text-gray-500">Ссылка</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-gray-200 dark:divide-gray-700">
                      {isLoading && (
                        <tr>
                          <td colSpan={7} className="px-6 py-10 text-center text-sm text-gray-500">
                            Загрузка угроз...
                          </td>
                        </tr>
                      )}
                      {!isLoading && visibleRows.length === 0 && (
                        <tr>
                          <td colSpan={7} className="px-6 py-10 text-center text-sm text-gray-500">
                            Ничего не найдено.
                          </td>
                        </tr>
                      )}
                      {visibleRows.map((threat) => (
                        <tr key={threat.id} className="hover:bg-gray-50 dark:hover:bg-gray-800">
                          <td className="max-w-md px-6 py-4">
                            <div className="flex items-start gap-3">
                              <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-gray-400" />
                              <div>
                                <p className="text-sm font-medium text-gray-900 dark:text-white">
                                  {threat.name}
                                </p>
                                {threat.ransomware && (
                                  <span className="mt-1 inline-block text-xs text-danger-500">
                                    используется ransomware-кампаниями
                                  </span>
                                )}
                              </div>
                            </div>
                          </td>
                          <td className="px-6 py-4 text-sm text-gray-600 dark:text-gray-300">
                            {threat.type}
                          </td>
                          <td className="px-6 py-4">
                            <Badge variant={threat.severity}>{threat.severity}</Badge>
                          </td>
                          <td className="px-6 py-4 text-sm text-gray-600 dark:text-gray-300">
                            {threat.source}
                          </td>
                          <td className="px-6 py-4 text-sm text-gray-600 dark:text-gray-300">
                            {threat.cve ?? threat.country ?? '—'}
                          </td>
                          <td className="whitespace-nowrap px-6 py-4 text-sm text-gray-600 dark:text-gray-300">
                            {threat.detected || '—'}
                          </td>
                          <td className="px-6 py-4">
                            {threat.source_url || threat.url ? (
                              <a
                                href={threat.source_url ?? threat.url}
                                target="_blank"
                                rel="noopener noreferrer"
                                className="inline-flex items-center gap-1 text-sm text-primary-500 hover:underline"
                              >
                                Открыть
                                <ExternalLink className="h-3.5 w-3.5" />
                              </a>
                            ) : (
                              <span className="text-sm text-gray-400">—</span>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </CardContent>
              </Card>
            )}

            {rows.length > MAX_ROWS && (
              <p className="mt-3 text-xs text-gray-500 dark:text-gray-400">
                Показано {MAX_ROWS} из {rows.length}. Уточните фильтры, чтобы сузить выборку.
              </p>
            )}
          </main>
        </div>
      </div>
    </AuthGuard>
  );
}
