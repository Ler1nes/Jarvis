export type ThreatSeverity = 'critical' | 'high' | 'medium' | 'low';

export interface Threat {
  id: string;
  name: string;
  type: string;
  severity: ThreatSeverity;
  detected: string;
  source: string;
  description?: string;
  source_url?: string;
  url?: string;
  cve?: string;
  country?: string;
  countries?: string[];
  ransomware?: boolean;
  updated?: string;
}

export interface ThreatSourceMeta {
  name: string;
  url: string;
  license?: string;
  status: 'ok' | 'error';
  http_status?: number;
  fetched_at?: string;
  items?: number;
  error?: string;
}

export interface ThreatStats {
  total: number;
  generated_at: string | null;
  fallback: boolean;
  sources: ThreatSourceMeta[];
  bySeverity: Record<string, number>;
  byType: Record<string, number>;
  bySource: Record<string, number>;
  byCountry: Record<string, number>;
}
