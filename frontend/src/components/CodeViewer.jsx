import { useEffect, useRef } from 'react';
import Editor from '@monaco-editor/react';

export default function CodeViewer({ code, findings = [], activeLine = null }) {
  const editorRef = useRef(null);
  const monacoRef = useRef(null);
  const decorationsRef = useRef([]);

  const applyDecorations = () => {
    const editor = editorRef.current;
    const monaco = monacoRef.current;
    if (!editor || !monaco) return;

    const newDecorations = findings
      .filter((f) => f.review_status !== 'false_positive')
      .map((f) => {
        const sevClass =
          f.vulnora_severity === 'Critical'
            ? 'vuln-line-critical'
            : f.vulnora_severity === 'High'
            ? 'vuln-line-high'
            : f.vulnora_severity === 'Medium'
            ? 'vuln-line-medium'
            : 'vuln-line-low';

        return {
          range: new monaco.Range(f.line_start, 1, f.line_end, 1),
          options: {
            isWholeLine: true,
            className: sevClass,
            hoverMessage: { value: `**${f.title}** (${f.vulnora_severity}): ${f.description}` },
          },
        };
      });

    decorationsRef.current = editor.deltaDecorations(decorationsRef.current, newDecorations);
  };

  const handleMount = (editor, monaco) => {
    editorRef.current = editor;
    monacoRef.current = monaco;
    applyDecorations();
  };

  useEffect(() => {
    applyDecorations();
  }, [findings, code]);

  useEffect(() => {
    if (activeLine && editorRef.current) {
      editorRef.current.revealLineInCenter(activeLine);
      editorRef.current.setPosition({ lineNumber: activeLine, column: 1 });
    }
  }, [activeLine]);

  return (
    <div className="h-[540px] w-full rounded-xl overflow-hidden border border-slate-800 bg-slate-900">
      <Editor
        height="100%"
        defaultLanguage="sol"
        theme="vs-dark"
        value={code}
        onMount={handleMount}
        options={{
          readOnly: true,
          minimap: { enabled: false },
          fontSize: 13,
          lineNumbers: 'on',
          scrollBeyondLastLine: false,
          wordWrap: 'on',
        }}
      />
    </div>
  );
}
