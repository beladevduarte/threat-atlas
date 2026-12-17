export type Verdict = 'malicious' | 'suspicious' | 'low' | 'clean' | 'unknown' | 'internal';
export type Tlp = 'clear' | 'green' | 'amber' | 'amber+strict' | 'red';

export interface Indicator {
  id: number;
  type: string;
  value: string;
  defanged: string;
  score: number;
  verdict: Verdict;
  tlp: Tlp;
  tags: string[];
  families: string[];
  techniques: string[];
  first_seen: string;
  last_seen: string;
  enriched_at: string | null;
}

export interface Breakdown {
  source: string;
  points: number;
  reliability: number;
  confidence: number;
  decay: number;
  summary: string;
}

export interface Sighting {
  id: number;
  source: string;
  reference: string;
  observed_at: string;
  malicious: boolean;
  confidence: number;
  family: string;
  tags: string[];
  summary: string;
  link: string;
}

export interface SourceStatus {
  source: string;
  status: 'hit' | 'miss' | 'cached' | 'skipped' | 'error';
  detail: string;
}

export interface IndicatorDetail extends Indicator {
  note: string;
  score_breakdown: Breakdown[];
  sightings: Sighting[];
  techniques_detail: { id: string; name: string; tactics: string[] }[];
  campaigns: { id: number; name: string }[];
  relations: number;
  same_family: Indicator[];
  sources: SourceStatus[] | null;
}

export interface Extracted {
  type: string;
  value: string;
  defanged: string;
  private: boolean;
  known: Indicator | null;
}

export interface GraphNode {
  id: number;
  type: string;
  value: string;
  verdict: Verdict;
  score: number;
  families: string[];
  root: boolean;
}

export interface Graph {
  nodes: GraphNode[];
  edges: { source: number; target: number; kind: string; via: string }[];
}

export interface Campaign {
  id: number;
  name: string;
  description: string;
  actor: string;
  status: 'active' | 'dormant' | 'closed';
  tlp: Tlp;
  techniques: string[];
  created_at: string;
  indicator_count: number;
  verdicts: Partial<Record<Verdict, number>>;
  families: string[];
  first_seen: string | null;
  last_seen: string | null;
}

export interface CampaignDetail extends Campaign {
  indicators: Indicator[];
  technique_counts: Record<string, number>;
  timeline: { at: string; source: string; summary: string; family: string; indicator: { id: number; type: string; value: string } }[];
  rejected?: string[];
}

export interface MatrixColumn {
  id: string;
  shortname: string;
  name: string;
  techniques: { id: string; name: string; count: number }[];
}

export interface Software {
  id: string;
  name: string;
  type: string;
  aliases: string[];
  techniques: string[];
}

export interface Source {
  name: string;
  label: string;
  homepage: string;
  types: string[];
  needs_key: boolean;
  configured: boolean;
  reliability: number;
}

export interface Stats {
  indicators: number;
  by_verdict: Partial<Record<Verdict, number>>;
  by_type: Record<string, number>;
  campaigns: number;
  top_families: { name: string; indicators: number }[];
  top_techniques: { id: string; name: string; count: number }[];
  sightings_per_day: { day: string; count: number }[];
  recent: Indicator[];
}
