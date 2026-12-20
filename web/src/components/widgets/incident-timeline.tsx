'use client';

import { Card, CardHeader, CardContent } from '@/components/ui/card/card';
import { LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer } from 'recharts';

const data = [
  { time: '00:00', incidents: 2 },
  { time: '04:00', incidents: 1 },
  { time: '08:00', incidents: 5 },
  { time: '12:00', incidents: 8 },
  { time: '16:00', incidents: 6 },
  { time: '20:00', incidents: 3 },
];

export function IncidentTimeline() {
  return (
    <Card>
      <CardHeader>
        <h2 className="text-lg font-semibold">Временная шкала инцидентов</h2>
      </CardHeader>
      <CardContent>
        <ResponsiveContainer width="100%" height={300}>
          <LineChart data={data}>
            <CartesianGrid strokeDasharray="3 3" />
            <XAxis dataKey="time" />
            <YAxis />
            <Tooltip />
            <Line
              type="monotone"
              dataKey="incidents"
              stroke="#0ea5e9"
              strokeWidth={2}
            />
          </LineChart>
        </ResponsiveContainer>
      </CardContent>
    </Card>
  );
}
