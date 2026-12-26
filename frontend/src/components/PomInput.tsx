import type { FormEvent, KeyboardEvent } from 'react';
import { LuArrowRight, LuFileCode2, LuFileText, LuTrash2 } from 'react-icons/lu';
import samplePomXml from '../../../samples/legacy-boot-2.7.pom.xml?raw';

const MAX_POM_BYTES = 512 * 1024;

interface PomInputProps {
  pomXml: string;
  isLoading: boolean;
  onChange: (value: string) => void;
  onSubmit: () => void;
}

function formatSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  return `${(bytes / 1024).toFixed(1)} KB`;
}

export function PomInput({
  pomXml,
  isLoading,
  onChange,
  onSubmit,
}: PomInputProps) {
  const isEmpty = pomXml.trim().length === 0;
  const isAnalyzeDisabled = isLoading || isEmpty;
  const byteSize = new TextEncoder().encode(pomXml).length;
  const lineCount = pomXml.length === 0 ? 0 : pomXml.split('\n').length;
  const isTooLarge = byteSize > MAX_POM_BYTES;

  function handleFormSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!isAnalyzeDisabled) {
      onSubmit();
    }
  }

  function handleKeyDown(event: KeyboardEvent<HTMLTextAreaElement>) {
    if (event.key === 'Enter' && (event.metaKey || event.ctrlKey)) {
      event.preventDefault();
      if (!isAnalyzeDisabled) {
        onSubmit();
      }
    }
  }

  return (
    <section className="card input-card" aria-labelledby="pom-input-heading">
      <div className="editor-bar">
        <div className="editor-tab">
          <LuFileCode2 size={15} aria-hidden="true" />
          <h2 id="pom-input-heading" className="editor-tab-title">
            pom.xml
          </h2>
        </div>
        <div className="editor-actions">
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            onClick={() => onChange(samplePomXml)}
            disabled={isLoading}
          >
            <LuFileText size={14} aria-hidden="true" />
            Load sample
          </button>
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            onClick={() => onChange('')}
            disabled={isLoading || pomXml.length === 0}
          >
            <LuTrash2 size={14} aria-hidden="true" />
            Clear
          </button>
        </div>
      </div>

      <form onSubmit={handleFormSubmit} className="pom-form">
        <label htmlFor="pom-xml-input" className="sr-only">
          Paste your pom.xml
        </label>
        <textarea
          id="pom-xml-input"
          className="pom-textarea"
          value={pomXml}
          onChange={(e) => onChange(e.target.value)}
          onKeyDown={handleKeyDown}
          placeholder={'Paste Maven pom.xml here, or click "Load sample" to try a legacy Spring Boot 2.7 project.\n\n<project xmlns="http://maven.apache.org/POM/4.0.0">\n  ...\n</project>'}
          rows={13}
          spellCheck={false}
          aria-describedby="pom-input-hint"
        />

        <div className="pom-form-footer">
          <div id="pom-input-hint" className="hint-text">
            <span className={isTooLarge ? 'hint-danger' : undefined}>
              {lineCount} {lineCount === 1 ? 'line' : 'lines'} · {formatSize(byteSize)} / 512 KB
            </span>
            <span className="hint-sep" aria-hidden="true">·</span>
            <span>Stateless — POM is never stored</span>
          </div>
          <div className="submit-group">
            <span className="kbd-hint" aria-hidden="true">
              <kbd>Ctrl</kbd>+<kbd>Enter</kbd>
            </span>
            <button
              type="submit"
              className="btn btn-primary"
              disabled={isAnalyzeDisabled}
            >
              {isLoading ? (
                <>
                  <span className="spinner" aria-hidden="true" />
                  Analyzing...
                </>
              ) : (
                <>
                  Analyze
                  <LuArrowRight size={15} aria-hidden="true" />
                </>
              )}
            </button>
          </div>
        </div>
      </form>
    </section>
  );
}
