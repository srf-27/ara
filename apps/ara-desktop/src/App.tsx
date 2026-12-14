export function App() {
  return (
    <main className="flex min-h-full flex-col items-center justify-center p-8 select-none">
      <section
        aria-label="Ara Desktop Shell"
        className="w-full max-w-md rounded-xl border border-[var(--color-border)] bg-[var(--color-surface)] p-6"
      >
        <div className="flex items-center gap-3">
          <svg
            aria-hidden="true"
            viewBox="0 0 32 32"
            className="h-8 w-8 shrink-0 text-[var(--color-foreground)]"
            fill="none"
          >
            <rect
              x="2"
              y="2"
              width="28"
              height="28"
              rx="7"
              stroke="currentColor"
              strokeWidth="2"
            />
            <path
              d="M16 8L23 23H19.4L17.9 19.6H14.1L12.6 23H9L16 8ZM15.1 16.8H16.9L16 14.5L15.1 16.8Z"
              fill="currentColor"
            />
          </svg>
          <div>
            <h1 className="text-base font-semibold tracking-tight">Ara Desktop</h1>
            <p className="text-xs text-[var(--color-muted)]">
              Low-privilege desktop shell · Phase S0-2
            </p>
          </div>
        </div>

        <dl className="mt-5 grid grid-cols-2 gap-3 border-t border-[var(--color-border)] pt-4 text-xs">
          <div>
            <dt className="text-[var(--color-muted)]">Runtime</dt>
            <dd className="mt-0.5 font-medium tabular-nums">Tauri 2.13.1</dd>
          </div>
          <div>
            <dt className="text-[var(--color-muted)]">Privilege</dt>
            <dd className="mt-0.5 font-medium">Least-privilege WebView</dd>
          </div>
        </dl>
      </section>
    </main>
  );
}
