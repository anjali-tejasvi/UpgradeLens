import type { FormEvent } from 'react';
import samplePomXml from '../../../samples/legacy-boot-2.7.pom.xml?raw';

interface PomInputProps {
  pomXml: string;
  isLoading: boolean;
  onChange: (value: string) => void;
  onSubmit: () => void;
}

export function PomInput({
  pomXml,
  isLoading,
  onChange,
  onSubmit,
}: PomInputProps) {
  const isAnalyzeDisabled = isLoading || pomXml.trim().length === 0;

  function handleFormSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!isAnalyzeDisabled) {
      onSubmit();
    }
  }

  function handleLoadSample() {
    onChange(samplePomXml);
  }

  return (
    <section className="panel" aria-labelledby="pom-input-heading">
      <div className="panel-header">
        <h2 id="pom-input-heading" className="panel-title">
          Maven POM Input
        </h2>
        <button
          type="button"
          className="btn btn-secondary"
          onClick={handleLoadSample}
          disabled={isLoading}
        >
          Load sample
        </button>
      </div>

      <form onSubmit={handleFormSubmit} className="pom-form">
        <label htmlFor="pom-xml-input" className="field-label">
          Paste your <code>pom.xml</code>
        </label>
        <textarea
          id="pom-xml-input"
          className="pom-textarea"
          value={pomXml}
          onChange={(e) => onChange(e.target.value)}
          placeholder="<project>...</project>"
          rows={12}
          spellCheck={false}
          aria-describedby="pom-input-hint"
        />
        <div className="pom-form-footer">
          <span id="pom-input-hint" className="hint-text">
            Stateless analysis — your POM is not stored. Max 512 KB.
          </span>
          <button
            type="submit"
            className="btn btn-primary"
            disabled={isAnalyzeDisabled}
          >
            {isLoading ? 'Analyzing...' : 'Analyze'}
          </button>
        </div>
      </form>
    </section>
  );
}
