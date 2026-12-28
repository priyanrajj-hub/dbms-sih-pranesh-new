import { KeyRound } from 'lucide-react';
import { openApiKeyModal } from '../api';

interface AuthPromptProps {
  invalid?: boolean;
  context?: string;
}

export function AuthPrompt({ invalid = false, context = 'this view' }: AuthPromptProps) {
  return (
    <div
      role="status"
      className="panel flex flex-wrap items-center justify-between gap-4 rounded-[6px] px-5 py-4"
      style={
        invalid
          ? {
              borderColor: 'var(--danger-border)',
              backgroundColor: 'var(--danger-soft)',
            }
          : undefined
      }
    >
      <div className="flex items-start gap-3">
        <KeyRound
          className="mt-0.5 h-4 w-4 shrink-0"
          style={{ color: invalid ? 'var(--danger)' : 'var(--warn)' }}
          aria-hidden="true"
        />
        <div className="space-y-0.5">
          <p className="text-[13px] font-medium text-[var(--ink)]">
            {invalid ? 'API key rejected (401)' : `API key required for ${context}`}
          </p>
          <p className="text-xs text-[var(--ink-secondary)]">
            {invalid
              ? 'The stored X-API-Key did not match SBOMFORGE_API_KEY on the server.'
              : 'Enter the server SBOMFORGE_API_KEY to load persisted scans. Stored in sessionStorage for this tab only.'}
          </p>
        </div>
      </div>
      <button
        type="button"
        onClick={openApiKeyModal}
        className="btn-primary inline-flex h-8 shrink-0 items-center gap-1.5 rounded-[4px] px-3.5 text-xs font-medium"
      >
        <KeyRound className="h-3.5 w-3.5" aria-hidden="true" />
        {invalid ? 'Update API key' : 'Enter API key'}
      </button>
    </div>
  );
}
