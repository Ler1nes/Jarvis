import { DashboardHeader } from '@/components/layout/header/header';
import { Sidebar } from '@/components/layout/sidebar/sidebar';
import { ThreatCounter } from '@/components/widgets/threat-counter';
import { IncidentTimeline } from '@/components/widgets/incident-timeline';
import { AttackMap } from '@/components/maps/attack-map';
import { Card, CardContent } from '@/components/ui/card/card';
import { AuthGuard } from '@/components/auth/auth-guard';
import { Activity, ShieldCheck, ShieldAlert } from 'lucide-react';

const kpis = [
  {
    label: 'Критические инциденты',
    value: '3',
    hint: 'требуют внимания',
    icon: ShieldAlert,
    color: 'text-danger-500',
  },
  {
    label: 'Заблокировано угроз',
    value: '1 284',
    hint: 'за последние 24ч',
    icon: ShieldCheck,
    color: 'text-success-500',
  },
  {
    label: 'ML-модели',
    value: '5 / 5',
    hint: 'онлайн',
    icon: Activity,
    color: 'text-primary-500',
  },
];

export default function DashboardPage() {
  return (
    <AuthGuard>
      <div className="flex h-screen bg-gray-50 dark:bg-gray-900">
        <Sidebar />
        <div className="flex-1 flex flex-col overflow-hidden">
          <DashboardHeader />
          <main className="flex-1 overflow-y-auto p-6">
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6 mb-6">
              <ThreatCounter />
              {kpis.map((kpi) => {
                const Icon = kpi.icon;
                return (
                  <Card key={kpi.label}>
                    <CardContent className="p-6">
                      <div className="flex items-center justify-between mb-4">
                        <h3 className="text-sm font-medium text-gray-500 dark:text-gray-400">
                          {kpi.label}
                        </h3>
                        <Icon className={`w-5 h-5 ${kpi.color}`} />
                      </div>
                      <div className="text-3xl font-bold text-gray-900 dark:text-white">
                        {kpi.value}
                      </div>
                      <p className="mt-2 text-sm text-gray-500 dark:text-gray-400">{kpi.hint}</p>
                    </CardContent>
                  </Card>
                );
              })}
            </div>
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 mb-6">
              <IncidentTimeline />
              <AttackMap />
            </div>
          </main>
        </div>
      </div>
    </AuthGuard>
  );
}
