export type LocaleCode = "en" | "fa" | "ar" | "es" | "fr" | "de" | "zh" | "ru" | "tr";

export interface LocaleMeta {
  code: LocaleCode;
  nativeName: string;
  englishName: string;
  shortLabel: string;
  dir: "ltr" | "rtl";
}

export const LOCALES: LocaleMeta[] = [
  { code: "en", nativeName: "English", englishName: "English", shortLabel: "EN", dir: "ltr" },
  { code: "fa", nativeName: "فارسی", englishName: "Persian", shortLabel: "FA", dir: "rtl" },
  { code: "ar", nativeName: "العربية", englishName: "Arabic", shortLabel: "AR", dir: "rtl" },
  { code: "tr", nativeName: "Türkçe", englishName: "Turkish", shortLabel: "TR", dir: "ltr" },
  { code: "de", nativeName: "Deutsch", englishName: "German", shortLabel: "DE", dir: "ltr" },
  { code: "fr", nativeName: "Français", englishName: "French", shortLabel: "FR", dir: "ltr" },
  { code: "es", nativeName: "Español", englishName: "Spanish", shortLabel: "ES", dir: "ltr" },
  { code: "ru", nativeName: "Русский", englishName: "Russian", shortLabel: "RU", dir: "ltr" },
  { code: "zh", nativeName: "中文", englishName: "Chinese", shortLabel: "ZH", dir: "ltr" },
];

export interface Translations {
  // Topbar & Navigation
  appTitle: string;
  selectLab: string;
  newBtn: string;
  blankLab: string;
  emptyTag: string;
  templatesLabel: string;
  run: string;
  pause: string;
  step: string;
  trace: string;
  valid: string;
  errSuffix: string;
  mcp: string;
  mcpLive: string;
  snapshotCreate: string;
  exportReport: string;
  stopSimulation: string;
  pluginsLabel: string;
  appearance: string;
  lightMode: string;
  darkMode: string;
  language: string;
  toggleLeft: string;
  toggleDock: string;
  toggleRight: string;

  // Device Palette & Node Categories
  devices: string;
  searchDevice: string;
  grpEndpoints: string;
  grpRouting: string;
  grpServices: string;
  devComputer: string;
  devServer: string;
  devWebServer: string;
  devDatabase: string;
  devIot: string;
  devContainer: string;
  devRouter: string;
  devSwitch: string;
  devLayer3Switch: string;
  devLoadBalancer: string;
  devInternetSim: string;
  devFirewall: string;
  devDns: string;
  devDhcp: string;
  devVpn: string;
  devProxy: string;
  devCustom: string;

  // Canvas & Context Menu
  selectTool: string;
  connectLinkTool: string;
  overlayNone: string;
  overlayHealth: string;
  overlayBandwidth: string;
  overlayLatency: string;
  overlayLoss: string;
  fit: string;
  snapOn: string;
  snapOff: string;
  layout: string;
  undo: string;
  redo: string;
  wiringFrom: string;
  clickDestination: string;
  esc: string;
  welcomeTitle: string;
  welcomeSubtitle: string;
  welcomeDesc: string;
  createEmptyLab: string;
  ctxOpenTerminal: string;
  ctxWireLink: string;
  ctxTraceHere: string;
  ctxTogglePower: string;
  ctxDeleteNode: string;
  ctxToggleLinkUp: string;
  ctxDeleteLink: string;
  dropHere: string;
  deliveredLabel: string;
  droppedAtLabel: string;

  // Right Panels (Inspector, Doctor, Benchmark, Chaos)
  tabInspector: string;
  tabDoctor: string;
  tabBenchmark: string;
  tabChaos: string;
  online: string;
  offline: string;
  wireLinkBtn: string;
  powerOff: string;
  powerOn: string;
  txRxFwd: string;
  dropsCpu: string;
  interfaces: string;
  add: string;
  staticRoutes: string;
  firewallRules: string;
  services: string;
  running: string;
  stopped: string;
  linkUp: string;
  linkDown: string;
  txPackets: string;
  lossQueueMtu: string;
  linkPresets: string;
  liveParams: string;
  bandwidth: string;
  latency: string;
  jitter: string;
  packetLoss: string;
  mtuBytes: string;
  operational: string;
  linkConnected: string;
  applyLive: string;
  emptyInspector: string;
  savedSnapshots: string;
  restore: string;

  // Doctor
  sourceNode: string;
  destination: string;
  dstPortOpt: string;
  analyzing: string;
  runDoctor: string;
  reachable: string;
  unreachable: string;
  altPaths: string;
  bottleneck: string;
  forwardPathTrace: string;
  hopsUnit: string;
  diagnosticFindings: string;
  definiteShort: string;
  probableShort: string;
  noIssuesFound: string;
  fixLabel: string;
  pluginDiagnostics: string;
  emptyDoctor: string;

  // Benchmark
  source: string;
  target: string;
  iterations: string;
  benchmarking: string;
  executeBenchmark: string;
  probesUnit: string;
  tcpThroughput: string;
  udpThroughput: string;
  jitterMean: string;
  rttDistribution: string;
  bottleneckLink: string;
  vsPreviousRun: string;
  regression: string;
  stable: string;
  emptyBenchmark: string;

  // Chaos
  chaosScenarioLabel: string;
  runningChaos: string;
  runChaos: string;
  assertionsPassed: string;
  assertionFailed: string;
  availability: string;
  downtimeRecovery: string;
  peakRttProbes: string;
  probeTimeline: string;
  emptyChaos: string;

  // Bottom Dock (Console, Packets, YAML, Events)
  tabConsole: string;
  tabPackets: string;
  tabYaml: string;
  tabEvents: string;
  isolatedSimConsole: string;
  consolePlaceholder: string;
  runCmd: string;
  clear: string;
  consoleReadyMsg: string;
  filterAll: string;
  filterBtn: string;
  rec: string;
  stop: string;
  importBtn: string;
  tcpStreams: string;
  dnsTx: string;
  pluginNotes: string;
  backpressureDrops: string;
  emptyPackets: string;
  colTimeMs: string;
  colTap: string;
  colProto: string;
  colSource: string;
  colDest: string;
  colLen: string;
  colInfo: string;
  frameLabel: string;
  bytesUnit: string;
  encrypted: string;
  rawHexAscii: string;
  selectPacketHint: string;
  applyYamlLive: string;
  downloadYaml: string;
  colSeq: string;
  colClockMs: string;
  colCategory: string;
  colMessage: string;
  emptyEvents: string;
  liveWsLatency: string;
  emptyLatency: string;

  // MCP Modal
  mcpModalTitle: string;
  close: string;
  mcpWhereRunning: string;
  mcpThisApp: string;
  mcpRemoteServer: string;
  mcpRemoteUrl: string;
  mcpTokenLabel: string;
  mcpTokenReq: string;
  mcpTokenOpt: string;
  mcpTesting: string;
  mcpTestBtn: string;
  mcpClientLabel: string;
  mcpTransportLabel: string;
  mcpTransportHttp: string;
  mcpTransportBridge: string;
  mcpCopyConfig: string;
  mcpCopied: string;
  mcpCliVerify: string;
  mcpConnectedAgents: string;
  refresh: string;
  mcpNoAgents: string;
  mcpNoAgentsHint: string;
  mcpLiveStream: string;
  mcpNoStream: string;
}
