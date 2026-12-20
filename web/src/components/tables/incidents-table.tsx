'use client';

import { useRouter } from 'next/navigation';
import { RefreshCw } from 'lucide-react';
import { Card, CardContent } from '@/components/ui/card/card';
import { Badge } from '@/components/ui/badge/badge';
import { Button } from '@/components/ui/button/button';
import { useIncidents } from '@/hooks/use-incidents';

export function IncidentsTable() {
  const router = useRouter();
  const { data: incidents, isLoading, isError, refetch } = useIncidents();

  if (isLoading) {
    return (
      <Card>
        <CardContent className="p-6">
          <div className="animate-pulse space-y-3">
            <div className="h-5 w-1/4 rounded bg-gray-200 dark:bg-gray-700" />
            <div className="h-5 w-full rounded bg-gray-200 dark:bg-gray-700" />
            <div className="h-5 w-full rounded bg-gray-200 dark:bg-gray-700" />
            <div className="h-5 w-2/3 rounded bg-gray-200 dark:bg-gray-700" />
          </div>
        </CardContent>
      </Card>
    );
  }

  if (isError) {
    return (
      <Card>
        <CardContent className="p-6 flex flex-col items-start gap-4">
          <p className="text-sm text-danger-500">Не удалось загрузить список инцидентов.</p>
          <Button variant="secondary" size="sm" onClick={() => refetch()}>
            <span className="inline-flex items-center gap-2">
              <RefreshCw className="w-4 h-4" />
              Повторить
            </span>
          </Button>
        </CardContent>
      </Card>
    );
  }

  if (!incidents || incidents.length === 0) {
    return (
      <Card>
        <CardContent className="p-6">
          <p className="text-sm text-gray-500 dark:text-gray-400">Инцидентов пока нет.</p>
        </CardContent>
      </Card>
    );
  }

  return (
    <Card>
      <CardContent className="p-0 overflow-x-auto">
        <table className="w-full">
          <thead className="bg-gray-50 dark:bg-gray-800 border-b">
            <tr>
              <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase">ID</th>
              <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase">Название</th>
              <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase">Severity</th>
              <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase">Status</th>
              <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase">Assignee</th>
              <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase">Created</th>
              <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-gray-200 dark:divide-gray-700">
            {incidents.map((incident) => (
              <tr key={incident.id} className="hover:bg-gray-50 dark:hover:bg-gray-800">
                <td className="px-6 py-4 text-sm font-medium text-primary-500 whitespace-nowrap">
                  {incident.id}
                </td>
                <td className="px-6 py-4 text-sm text-gray-900 dark:text-white">
                  {incident.title}
                </td>
                <td className="px-6 py-4">
                  <Badge variant={incident.severity}>{incident.severity}</Badge>
                </td>
                <td className="px-6 py-4">
                  <Badge variant="outline">{incident.status}</Badge>
                </td>
                <td className="px-6 py-4 text-sm text-gray-600 dark:text-gray-300 whitespace-nowrap">
                  {incident.assignee ?? '—'}
                </td>
                <td className="px-6 py-4 text-sm text-gray-600 dark:text-gray-300 whitespace-nowrap">
                  {incident.created}
                </td>
                <td className="px-6 py-4">
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => router.push(`/incidents/${encodeURIComponent(incident.id)}`)}
                  >
                    View
                  </Button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </CardContent>
    </Card>
  );
}
