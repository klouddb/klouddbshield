/**
 * PgAudit report registry — drives tabbed dashboard report tabs.
 */
export const PGAUDIT_REPORTS = [
  {
    id: 'privileged-activity',
    tabId: 'pgaudit-tab-privileged',
    label: 'Privileged Activity',
    reportClass: 'privileged',
    endpointKey: 'privilegedActivity',
    question: 'What did DBAs do?',
    description: 'Superuser and privileged-role activity, summarized by user',
  },
  {
    id: 'role-changes',
    tabId: 'pgaudit-tab-role-changes',
    label: 'Role Changes',
    reportClass: 'role_change',
    endpointKey: 'roleChanges',
    question: 'Who got elevated privileges?',
    description: 'GRANT, REVOKE, CREATE / ALTER / DROP ROLE',
  },
  {
    id: 'schema-changes',
    tabId: 'pgaudit-tab-schema-changes',
    label: 'Schema Changes',
    reportClass: 'schema_change',
    endpointKey: 'schemaChanges',
    question: 'Were production changes approved?',
    description: 'ALTER / CREATE / DROP TABLE and CREATE INDEX',
  },
  {
    id: 'pii-access',
    tabId: 'pgaudit-tab-pii-access',
    label: 'PII column access',
    reportClass: 'pii_access',
    endpointKey: 'piiAccess',
    question: 'Who accessed PII columns?',
    description: 'SQL touching PII scanner inventory (requires PII scan + read logging)',
  },
];

export const PGAUDIT_READINESS_TAB = {
  id: 'readiness',
  tabId: 'pgaudit-tab-readiness',
  label: 'Readiness',
};

export const PGAUDIT_APPROVAL_STATUSES = [
  { value: 'approved', label: 'Approved' },
  { value: 'pending', label: 'Pending' },
  { value: 'not_required', label: 'Not required' },
];
