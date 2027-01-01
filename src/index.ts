export { HealthMonitor } from './client/HealthMonitor';
export type {
  HealthMonitorConfig,
  HealthStatus,
  CircuitBreakerConfig,
} from './client/HealthMonitor';

export type {
  SecurityContext,
  AuditEvent,
  AuditEventType,
} from './common/SecurityConfig';

export { AuthHardening } from './common/AuthHardening';
export type {
  AuthHardeningConfig,
  LockoutResult,
} from './common/AuthHardening';
