import {
  ApplicationConfig,
  ChangeDetectionStrategy,
  Component,
  provideBrowserGlobalErrorListeners,
  provideZonelessChangeDetection,
} from '@angular/core';
import { provideHttpClient, withFetch, withInterceptors } from '@angular/common/http';
import { RouterOutlet, Routes, provideRouter, withComponentInputBinding } from '@angular/router';
import { demoInterceptors, demoProviders } from './demo/demo-mode';
import { Shell } from './layout/shell';

const routes: Routes = [
  {
    path: '',
    component: Shell,
    children: [
      { path: '', pathMatch: 'full', loadComponent: () => import('./pages/lookup').then((m) => m.LookupPage) },
      { path: 'indicadores', loadComponent: () => import('./pages/indicators').then((m) => m.IndicatorsPage) },
      { path: 'indicadores/:id', loadComponent: () => import('./pages/indicator').then((m) => m.IndicatorPage) },
      { path: 'campanhas', loadComponent: () => import('./pages/campaigns').then((m) => m.CampaignsPage) },
      { path: 'campanhas/:id', loadComponent: () => import('./pages/campaign').then((m) => m.CampaignPage) },
      { path: 'attack', loadComponent: () => import('./pages/attack').then((m) => m.AttackPage) },
      { path: 'fontes', loadComponent: () => import('./pages/sources').then((m) => m.SourcesPage) },
    ],
  },
  { path: '**', redirectTo: '' },
];

export const appConfig: ApplicationConfig = {
  providers: [
    provideBrowserGlobalErrorListeners(),
    provideZonelessChangeDetection(),
    provideHttpClient(withFetch(), withInterceptors(demoInterceptors)),
    provideRouter(routes, withComponentInputBinding()),
    ...demoProviders,
  ],
};

@Component({
  selector: 'app-root',
  imports: [RouterOutlet],
  template: `<router-outlet />`,
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class App {}
