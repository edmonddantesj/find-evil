/** Typed interfaces for SIFT forensic tool outputs */

export interface AmcacheEntry {
  sha1: string;
  path: string;
  name: string;
  firstRun: string;
  lastModified: string;
  publisher?: string;
  version?: string;
}

export interface MFTEntry {
  recordNumber: number;
  filename: string;
  parentPath: string;
  created: string;
  modified: string;
  accessed: string;
  mftModified: string;
  size: number;
  isDirectory: boolean;
  isDeleted: boolean;
}

export interface PrefetchEntry {
  executable: string;
  runCount: number;
  lastRun: string;
  previousRuns: string[];
  volumeSerial: string;
  filesAccessed: string[];
}

export interface EvtxRecord {
  eventId: number;
  channel: string;
  provider: string;
  timestamp: string;
  level: string;
  computer: string;
  data: Record<string, unknown>;
}

export interface RegistryKey {
  path: string;
  values: RegistryValue[];
  lastWritten: string;
}

export interface RegistryValue {
  name: string;
  type: string;
  data: string;
}

export interface TimelineEntry {
  timestamp: string;
  source: string;
  artifact: string;
  action: string;
  detail: string;
  evidenceFile?: string;
}

export interface ShimcacheEntry {
  order: number;
  path: string;
  lastModified: string;
  execFlag: boolean;
}

export interface UserAssistEntry {
  name: string;
  runCount: number;
  focusCount: number;
  lastRun: string;
  focusTime: number;
}

export interface NetworkConnection {
  localAddress: string;
  localPort: number;
  remoteAddress: string;
  remotePort: number;
  state: string;
  pid: number;
  processName: string;
  timestamp?: string;
}

export interface BrowserHistory {
  url: string;
  title: string;
  visitCount: number;
  lastVisit: string;
  browser: string;
  profile?: string;
}
