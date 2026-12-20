import { IncidentsTable } from '@/components/tables/incidents-table';

export default function IncidentsPage() {
  return (
    <div className="p-6">
      <h1 className="text-2xl font-bold mb-6">Инциденты</h1>
      <IncidentsTable />
    </div>
  );
}
