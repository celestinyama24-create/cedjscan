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

## Validation automatisée de CEDJSCAN

Le dépôt étant privé, le runner du dépôt CEDJSCAN ne pouvait pas le cloner avec son propre jeton. Le contrôle a donc été lancé depuis un runner temporaire du dépôt privé CedjVendo : celui-ci a récupéré la branche publique `phase3-postgres-supabase` de CEDJSCAN, installé le paquet et exécuté réellement :

```bash
secuscan supabase/migrations --json --no-history --fail-on none
```

Résultat GitHub Actions : run `52391730112`, conclusion **success**. Le contrôle a confirmé 23 migrations, 10 tables publiques toutes protégées par RLS et **zéro constat DB-001 à DB-005**. Le workflow de validation a ensuite été retiré en réinitialisant sa branche temporaire sur le commit source ; aucun fichier de l'application n'a été modifié sur `main`.

La revue manuelle et le scan réel concordent. Les 8 cas vulnérables et les 8 cas sûrs du corpus CEDJSCAN couvrent séparément les familles RLS, grants et SECURITY DEFINER.

