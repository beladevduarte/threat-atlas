import { layout } from './graph';
import { Graph } from '../core/models';

const node = (id: number, root = false) => ({ id, type: 'domain', value: `n${id}.example`, verdict: 'unknown' as const, score: 0, families: [], root });

describe('layout do grafo', () => {
  it('põe o indicador no centro e os vizinhos em anéis', () => {
    const g: Graph = {
      nodes: [node(1, true), node(2), node(3), node(4)],
      edges: [
        { source: 1, target: 2, kind: 'hosted_on', via: 'atlas' },
        { source: 3, target: 1, kind: 'drops', via: 'urlhaus' },
        { source: 2, target: 4, kind: 'resolves_to', via: 'threatfox' },
      ],
    };
    const { nodes, edges } = layout(g);
    const ring = Object.fromEntries(nodes.map((n) => [n.id, n.ring]));
    expect(ring).toEqual({ 1: 0, 2: 1, 3: 1, 4: 2 });
    expect(edges).toHaveLength(3);
    const root = nodes.find((n) => n.root)!;
    expect([root.x, root.y]).toEqual([360, 220]);
  });

  it('desenha uma linha só para ligação contada pelas duas pontas', () => {
    const g: Graph = {
      nodes: [node(1, true), node(2)],
      edges: [
        { source: 1, target: 2, kind: 'hosted_on', via: 'atlas' },
        { source: 2, target: 1, kind: 'hosts', via: 'urlhaus' },
      ],
    };
    expect(layout(g).edges.map((e) => e.kind)).toEqual(['hosted_on']);
  });

  it('sem raiz não desenha nada', () => {
    expect(layout({ nodes: [node(1)], edges: [] }).nodes).toEqual([]);
  });
});
