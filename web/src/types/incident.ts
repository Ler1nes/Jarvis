export interface Incident {
  id: string;
  title: string;
  description: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  status: 'new' | 'triage' | 'investigation' | 'containment' | 'closed';
  type: string;
  assignee?: string;
  created: string;
  updated: string;
}
