import Link from 'next/link';
import { Activity, ArrowRight, Brain, Lock, Shield } from 'lucide-react';

const features = [
  {
    icon: Shield,
    title: 'Обнаружение угроз',
    description: 'ML-модели выявляют аномалии, вредоносное ПО, фишинг и DDoS в реальном времени.',
  },
  {
    icon: Brain,
    title: 'AI-аналитика',
    description: 'Автоматическая корреляция событий, оценка рисков и приоритизация инцидентов.',
  },
  {
    icon: Activity,
    title: 'Реагирование',
    description: 'Плейбуки, интеграции с firewall/EDR/SIEM и контроль исполнения действий.',
  },
];

export default function HomePage() {
  return (
    <main className="min-h-screen bg-slate-950 text-slate-100">
      <div className="mx-auto flex min-h-screen max-w-6xl flex-col px-6">
        <header className="flex h-20 items-center justify-between">
          <div className="flex items-center gap-3">
            <span className="flex h-10 w-10 items-center justify-center rounded-xl bg-primary-500/15 text-primary-500">
              <Shield className="h-6 w-6" />
            </span>
            <span className="text-xl font-bold tracking-tight">Jarvis</span>
          </div>
          <nav className="flex items-center gap-3">
            <Link
              href="/login"
              className="rounded-lg px-4 py-2 text-sm font-medium text-slate-300 transition-colors hover:bg-slate-800 hover:text-white"
            >
              Войти
            </Link>
            <Link
              href="/dashboard"
              className="rounded-lg bg-primary-500 px-4 py-2 text-sm font-medium text-white transition-colors hover:bg-primary-600"
            >
              Открыть консоль
            </Link>
          </nav>
        </header>

        <section className="flex flex-1 flex-col items-center justify-center py-16 text-center">
          <span className="mb-6 inline-flex items-center gap-2 rounded-full border border-primary-500/30 bg-primary-500/10 px-4 py-1.5 text-xs font-medium uppercase tracking-wider text-primary-500">
            <Lock className="h-3.5 w-3.5" />
            AI-powered cybersecurity platform
          </span>
          <h1 className="max-w-3xl text-balance text-4xl font-bold leading-tight tracking-tight sm:text-6xl">
            Jarvis — центр управления{' '}
            <span className="bg-gradient-to-r from-primary-500 to-cyan-300 bg-clip-text text-transparent">
              кибербезопасностью
            </span>
          </h1>
          <p className="mt-6 max-w-2xl text-lg text-slate-400">
            Мониторинг сети, конечных точек, логов и облака. Машинное обучение, карта атак,
            автоматическое реагирование и единая лента инцидентов.
          </p>
          <div className="mt-10 flex flex-wrap items-center justify-center gap-4">
            <Link
              href="/login"
              className="inline-flex items-center gap-2 rounded-lg bg-primary-500 px-6 py-3 text-base font-medium text-white transition-colors hover:bg-primary-600"
            >
              Начать работу
              <ArrowRight className="h-5 w-5" />
            </Link>
            <Link
              href="/dashboard"
              className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-900 px-6 py-3 text-base font-medium text-slate-200 transition-colors hover:border-slate-500 hover:bg-slate-800"
            >
              Демо-панель
            </Link>
          </div>

          <div className="mt-20 grid w-full grid-cols-1 gap-6 text-left md:grid-cols-3">
            {features.map((feature) => {
              const Icon = feature.icon;
              return (
                <div
                  key={feature.title}
                  className="rounded-2xl border border-slate-800 bg-slate-900/60 p-6"
                >
                  <span className="mb-4 flex h-11 w-11 items-center justify-center rounded-xl bg-primary-500/15 text-primary-500">
                    <Icon className="h-5 w-5" />
                  </span>
                  <h2 className="text-lg font-semibold text-white">{feature.title}</h2>
                  <p className="mt-2 text-sm leading-relaxed text-slate-400">
                    {feature.description}
                  </p>
                </div>
              );
            })}
          </div>
        </section>
      </div>
    </main>
  );
}
