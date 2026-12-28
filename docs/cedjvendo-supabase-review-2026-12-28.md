# Revue manuelle des migrations Supabase de CedjVendo — 2026-12-28

## Périmètre

- Dépôt source : `celestinyama24-create/gestion-stock` (dépôt privé).
- Référence examinée : commit `20fd4514831deafd90c86964ef3fb79832eb9976`.
- Fichiers examinés : les 23 migrations SQL présentes dans `supabase/migrations`.
- Cette revue est une inspection statique des migrations, sans exécution SQL ni accès à une base de production.

## Inventaire et résultats

- Le snapshot contient **10 tables dans le schéma public** (la feuille de route parlait de 8 ; le dépôt a évolué).
- Les 10 tables publiques disposent d'une instruction `ALTER TABLE ... ENABLE ROW LEVEL SECURITY`, parfois dans une migration ultérieure à leur création.
- Une table interne existe dans le schéma privé ; elle n'est pas une table publique exposée et aucun droit anon/public n'a été relevé pour elle.
- Aucune politique `USING (true)` ou `WITH CHECK (true)` applicable à anon/public n'a été relevée.
- Les fonctions `SECURITY DEFINER` examinées fixent un `search_path` dans leur définition ou par une instruction `ALTER FUNCTION ... SET search_path`.
- Aucun `GRANT` explicite à `anon` ou `PUBLIC` n'a été relevé dans les migrations examinées ; les droits observés sont destinés notamment à `authenticated`, `service_role` ou au rôle de migration.

## Correspondance avec les règles DB

| Règle | Résultat attendu sur ce snapshot |
|---|---|
| DB-001 — table publique sans RLS avec grant anon/public | Aucun candidat relevé |
| DB-002 — politique ouverte pour anon/public | Aucun candidat relevé |
| DB-003 — SECURITY DEFINER sans search_path | Aucun candidat relevé |
| DB-004 — grant d'écriture large à anon/public | Aucun candidat relevé |
| DB-005 — fonction SECURITY DEFINER explicitement exposée à anon/public | Aucun candidat relevé |

## Limite importante de validation

Cette revue a été réalisée en lisant les 23 migrations via l'accès GitHub autorisé. L'exécution automatique du binaire CEDJSCAN sur le dépôt privé n'a pas pu être effectuée depuis les runners du dépôt CEDJSCAN : leur jeton GitHub n'a pas accès à `gestion-stock` (réponse « Repository not found »). Le workflow inter-dépôts tenté pour ce contrôle a donc été retiré ; aucun accès ou jeton supplémentaire n'a été créé.

En conséquence, **les résultats ci-dessus sont une revue manuelle et non un rapport d'exécution CEDJSCAN sur le dépôt privé**. Les tests de CEDJSCAN couvrent séparément 8 cas SQL vulnérables et 8 cas sûrs, dont les scénarios de RLS, grants et SECURITY DEFINER. Pour une preuve automatisée sur le dépôt privé, le scan devra être lancé depuis un runner ayant un accès de lecture autorisé à ce dépôt.

