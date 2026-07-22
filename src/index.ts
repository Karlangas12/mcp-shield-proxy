/**
 * API pública de mcp-shield-proxy.
 *
 * Además de la CLI, el activo se puede usar como librería: para construir un
 * inspector propio, reutilizar los detectores en otra herramienta o verificar
 * una auditoría desde código.
 */

export { createInspector } from './inspector.js';
export type { Inspection, Inspector, InspectorOptions, Reason, Verdict, Confirmer } from './inspector.js';

export { configSchema } from './config/schema.js';
export type {
  ShieldConfig,
  ToolAction,
  ToolRule,
  FindingAction,
  BuiltinDetector,
} from './config/schema.js';

export { loadConfig, findConfigFile, validateConfig, parseConfigContent } from './config/load.js';
export type { LoadedConfig } from './config/load.js';
export { DEFAULT_CONFIG_YAML, CONFIG_FILENAMES } from './config/defaults.js';

export {
  buildDetectors,
  findSecrets,
  redactText,
  redactValue,
  maskValue,
  passesLuhn,
} from './rules/secrets.js';
export type { Detector, SecretFinding, RedactionResult } from './rules/secrets.js';

export {
  analyzeInjection,
  buildInjectionPatterns,
  wrapSuspiciousContent,
} from './rules/injection.js';
export type { InjectionAnalysis, InjectionFinding, InjectionPattern } from './rules/injection.js';

export { compileToolRules, createToolPolicy, decideTool } from './rules/tools.js';
export type { CompiledToolRule, ToolDecision, ToolPolicy } from './rules/tools.js';

export { createAuditLog, verifyAuditLog, computeHash, canonicalize, expandPath } from './audit.js';
export type { AuditLog, AuditRecord, SignedAuditRecord, VerificationResult } from './audit.js';

export { LineFramer, parseLine, serializeMessage } from './jsonrpc/framing.js';
export type { FramedLine } from './jsonrpc/framing.js';

export {
  buildBlockedResponse,
  extractResultText,
  extractToolCall,
  extractToolList,
  isJsonRpcMessage,
  isNotification,
  isRequest,
  isResponse,
  mapResultText,
} from './jsonrpc/types.js';
export type {
  ContentBlock,
  Direction,
  JsonRpcId,
  JsonRpcMessage,
  JsonRpcNotification,
  JsonRpcRequest,
  JsonRpcResponse,
  ToolCall,
  ToolDescriptor,
} from './jsonrpc/types.js';

export { startStdioProxy } from './proxy/stdio.js';
export type { StdioProxy, StdioProxyOptions } from './proxy/stdio.js';

export { startHttpProxy } from './proxy/http.js';
export type { HttpProxy, HttpProxyOptions } from './proxy/http.js';

export { confirmToolCall } from './confirm.js';
export type { ConfirmOptions, ConfirmOutcome } from './confirm.js';
