'use client';

import { useQuery } from '@tanstack/react-query';
import { api, type QueryParams } from '@/lib/api/client';

export function useIncidents(filters?: QueryParams) {
  return useQuery({
    queryKey: ['incidents', filters],
    queryFn: () => api.incidents.list(filters),
  });
}

export function useIncident(id: string) {
  return useQuery({
    queryKey: ['incident', id],
    queryFn: () => api.incidents.get(id),
    enabled: Boolean(id),
  });
}
