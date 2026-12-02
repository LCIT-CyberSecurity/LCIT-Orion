# Restitution des observations par sonde et zone

## Wireframe intégré au détail du scan

```text
Observations des sondes distantes     [résultats techniques bruts]

Observations d’exposition par zone
Chaque ligne = une mesure conservée; le silence ne prouve pas une fermeture.

Cible       Moteur / port    Point d’observation    État mesuré    Observé le
app.example TLS · 443        DMZ / probe-dmz       observed       10:14:03Z
app.example TLS · 443        LAN / probe-lan       indeterminate  10:14:06Z
```

La matrice est insérée dans la page de détail déjà utilisée; elle ne crée ni navigation principale, ni table de données parallèle. Les lignes restent séparées par tâche, cible, protocole/port, sonde et zone. Le timestamp provient de l’observation ou, si le moteur ne l’a pas fourni, de la réception centrale de l’événement. Les statuts techniques sont conservés sans convertir un timeout, un résultat inconnu ou une sonde silencieuse en « fermé ».

## Données et limites

- Source : tâches et événements distants déjà persistés par Orion. Aucun nouveau scan ou appel réseau n’est déclenché par l’affichage.
- Les observations hors des cibles/ports de la tâche sont ignorées par la matrice.
- Un résultat terminal sans observation par cible/port donne `unknown`; tâche annulée/en file donne `not_tested`; échec technique donne `error`.
- Les lignes incluent le nom de la sonde, la zone, l’engine, le protocole/port et l’heure. Les données restent propres à un scan; aucune comparaison temporelle ni identité d’équipement basée sur MAC n’est créée.
- Les rapports HTML et Markdown multiprotocole reprennent la matrice. Si l’export CSV est activé, `remote-exposure-matrix.csv` expose les mêmes champs; les cellules susceptibles d’être interprétées comme formules sont neutralisées.
- La cartographie globale et la recette Docker multi-sondes restent à valider avant clôture. Les vues existantes ne changent pas les notes TLS/SSH/IPsec.
