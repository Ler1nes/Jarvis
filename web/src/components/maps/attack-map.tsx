'use client';

import dynamic from 'next/dynamic';
import { Card, CardHeader, CardContent } from '@/components/ui/card/card';

const MapView = dynamic(() => import('./attack-map-view'), {
  ssr: false,
  loading: () => (
    <div className="h-[400px] flex items-center justify-center text-sm text-gray-500 dark:text-gray-400">
      Загрузка карты...
    </div>
  ),
});

export function AttackMap() {
  return (
    <Card>
      <CardHeader>
        <h2 className="text-lg font-semibold">Карта атак</h2>
      </CardHeader>
      <CardContent>
        <div className="h-[400px] rounded-lg overflow-hidden">
          <MapView />
        </div>
      </CardContent>
    </Card>
  );
}
