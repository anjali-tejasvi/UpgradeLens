import { useEffect, useState } from 'react';
import { LuCheck, LuCopy } from 'react-icons/lu';
import type { AnalysisReport } from '../types/analysis.ts';
import { buildMarkdownReport } from '../utils/markdownReport.ts';

interface CopyMarkdownButtonProps {
  report: AnalysisReport;
}

export function CopyMarkdownButton({ report }: CopyMarkdownButtonProps) {
  const [copied, setCopied] = useState(false);
  const [fallbackMarkdown, setFallbackMarkdown] = useState<string | null>(null);

  useEffect(() => {
    setCopied(false);
    setFallbackMarkdown(null);
  }, [report]);

  useEffect(() => {
    if (!copied) return;
    const timer = window.setTimeout(() => setCopied(false), 3000);
    return () => window.clearTimeout(timer);
  }, [copied]);

  async function handleCopy() {
    const markdown = buildMarkdownReport(report);
    setFallbackMarkdown(null);

    if (!navigator.clipboard || typeof navigator.clipboard.writeText !== 'function') {
      setFallbackMarkdown(markdown);
      return;
    }

    try {
      await navigator.clipboard.writeText(markdown);
      setCopied(true);
    } catch {
      setFallbackMarkdown(markdown);
    }
  }

  return (
    <div className="copy-markdown-wrapper">
      <div className="copy-markdown-controls">
        <button
          type="button"
          className={`btn btn-secondary btn-sm ${copied ? 'btn-success' : ''}`}
          onClick={handleCopy}
        >
          {copied ? <LuCheck size={14} aria-hidden="true" /> : <LuCopy size={14} aria-hidden="true" />}
          Copy as Markdown
        </button>
        <span className="copy-status" role="status" aria-live="polite">
          {copied ? 'Copied' : ''}
        </span>
      </div>

      {fallbackMarkdown !== null ? (
        <div className="card copy-fallback" role="region" aria-label="Markdown report fallback">
          <label htmlFor="markdown-fallback-textarea" className="field-label">
            Clipboard access failed. Copy the Markdown report below manually:
          </label>
          <textarea
            id="markdown-fallback-textarea"
            className="pom-textarea markdown-fallback-textarea"
            readOnly
            value={fallbackMarkdown}
            rows={10}
            onFocus={(e) => e.currentTarget.select()}
          />
        </div>
      ) : null}
    </div>
  );
}
