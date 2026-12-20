'use client';

import { Card, CardContent } from '@/components/ui/card/card';
import { AlertTriangle, TrendingUp, TrendingDown } from 'lucide-react';

export function ThreatCounter() {
  // Здесь будет использование useQuery для получения данных
  const threatsCount = 12;
  const trend = 5; // процент изменения

  return (
    <Card>
      <CardContent className="p-6">
        <div className="flex items-center justify-between mb-4">
          <h3 className="text-sm font-medium text-gray-500 dark:text-gray-400">
            Активные угрозы
          </h3>
          <AlertTriangle className="w-5 h-5 text-danger-500" />
        </div>

        <div className="flex items-end justify-between">
          <div>
            <div className="text-3xl font-bold text-gray-900 dark:text-white">
              {threatsCount}
            </div>
            <div className="flex items-center gap-1 mt-2">
              {trend > 0 ? (
                <>
                  <TrendingUp className="w-4 h-4 text-danger-500" />
                  <span className="text-sm text-danger-500">+{trend}%</span>
                </>
              ) : (
                <>
                  <TrendingDown className="w-4 h-4 text-success-500" />
                  <span className="text-sm text-success-500">{trend}%</span>
                </>
              )}
              <span className="text-sm text-gray-500 dark:text-gray-400">
                за 24ч
              </span>
            </div>
          </div>
        </div>
      </CardContent>
    </Card>
  );
}
