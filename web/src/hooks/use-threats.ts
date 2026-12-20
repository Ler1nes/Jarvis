'use client';

import { useQuery } from '@tanstack/react-query';
import { api, type QueryParams } from '@/lib/api/client';

export function useThreats(filters?: QueryParams) {
  return useQuery({
    queryKey: ['threats', filters],
    queryFn: () => api.threats.list(filters),
  });
}

export function useThreatStats() {
  return useQuery({
    queryKey: ['threats', 'stats'],
    queryFn: () => api.threats.stats(),
  });
}
