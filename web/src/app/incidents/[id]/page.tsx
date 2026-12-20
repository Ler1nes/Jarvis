import { IncidentDetail } from '@/components/features/incident-detail';

export default function IncidentDetailPage({ params }: { params: { id: string } }) {
  return <IncidentDetail incidentId={params.id} />;
}
