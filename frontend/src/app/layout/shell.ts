import { ChangeDetectionStrategy, Component, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { RouterLink, RouterLinkActive, RouterOutlet } from '@angular/router';
import { ApiKey } from '../core/api';
import { DEMO } from '../demo/demo-mode';

@Component({
  selector: 'app-shell',
  imports: [RouterOutlet, RouterLink, RouterLinkActive, FormsModule],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <header class="masthead">
      <a routerLink="/" class="brand">
        <img src="favicon.svg" alt="" width="26" height="26" />
        <span>Threat Atlas</span>
      </a>
      <nav>
        <a routerLink="/" routerLinkActive="on" [routerLinkActiveOptions]="{ exact: true }">Consulta</a>
        <a routerLink="/indicadores" routerLinkActive="on">Indicadores</a>
        <a routerLink="/campanhas" routerLinkActive="on">Campanhas</a>
        <a routerLink="/attack" routerLinkActive="on">ATT&amp;CK</a>
        <a routerLink="/fontes" routerLinkActive="on">Fontes</a>
      </nav>
      <div class="key">
        @if (editing()) {
          <input type="password" [(ngModel)]="draft" placeholder="X-Api-Key" (keyup.enter)="save()" aria-label="Chave da API" />
          <button class="btn small" (click)="save()">Salvar</button>
        } @else {
          <button class="btn small ghost" (click)="editing.set(true)">
            {{ key.value() ? 'Chave da API definida' : 'Definir chave da API' }}
          </button>
        }
      </div>
    </header>
    @if (demo) {
      <p class="demo">Demonstração só de leitura, com indicadores fictícios gravados da API. Experimente consultar <span class="mono">203.0.113.45</span>. <a href="https://github.com/beladevduarte/threat-atlas" target="_blank" rel="noopener">Código no GitHub</a></p>
    }
    <main><router-outlet /></main>
    <footer>
      Dados de abuse.ch, AbuseIPDB, VirusTotal, AlienVault OTX e CISA KEV, conforme os termos de cada fonte.
      Técnicas do <a href="https://attack.mitre.org" target="_blank" rel="noopener">MITRE ATT&amp;CK®</a>.
    </footer>
  `,
  styles: `
    .demo { max-width: 1240px; margin: 0 auto; padding: 0.7rem 2rem; color: var(--ink-2); font-size: 0.85rem; border-bottom: 1px dotted var(--rule); }
    .masthead { display: flex; align-items: center; gap: 2rem; padding: 0.9rem 2rem; border-bottom: 1px solid var(--rule); background: var(--paper); position: sticky; top: 0; z-index: 5; }
    .brand { display: flex; align-items: center; gap: 0.6rem; font-family: var(--serif); font-size: 1.25rem; font-weight: 600; color: var(--ink); text-decoration: none; }
    nav { display: flex; gap: 1.4rem; flex: 1; }
    nav a { color: var(--ink-2); text-decoration: none; padding: 0.3rem 0; border-bottom: 2px solid transparent; }
    nav a.on { color: var(--ink); border-bottom-color: var(--accent); }
    .key { display: flex; gap: 0.4rem; }
    .key input { width: 14rem; }
    main { max-width: 1240px; min-height: 100vh; margin: 0 auto; padding: 2rem; }
    footer { max-width: 1240px; margin: 2rem auto 0; padding: 1.2rem 2rem 2.5rem; color: var(--ink-3); font-size: 0.8rem; border-top: 1px solid var(--rule); }
    @media (max-width: 900px) { .masthead { flex-wrap: wrap; gap: 0.8rem; padding: 0.8rem 1rem; } nav { order: 3; flex-basis: 100%; overflow-x: auto; } main { padding: 1.2rem 1rem; } }
  `,
})
export class Shell {
  protected readonly demo = DEMO;
  protected readonly key = inject(ApiKey);
  protected readonly editing = signal(false);
  protected draft = this.key.value();

  save(): void {
    this.key.set(this.draft.trim());
    this.editing.set(false);
  }
}
