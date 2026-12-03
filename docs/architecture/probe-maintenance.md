# Architecture proposée : maintenance des sondes Orion (LST-43)

> Statut : proposition de conception, non déployée. Elle ne modifie ni les services existants ni le modèle d'exécution de la sonde. Les validations hôte Debian 13/systemd et les décisions d'exploitation restent nécessaires avant mise en œuvre.

## État vérifié et contraintes

- Orion Probe est actuellement empaquetable au format Debian et utilise une unité systemd native sous Debian.
- Le service tourne sous un compte dédié non privilégié; les secrets de configuration et la clé TLS sont hors dépôt.
- Orion central initie le contrôle et les opérations de gestion vers la sonde.
- Le canal de contrôle s'appuie sur mTLS avec certificats de la PKI interne; le bearer token applicatif reste une seconde barrière. La rotation et la distribution des identités restent des opérations explicitement autorisées.
- Les mises à jour ne sont pas validées sur un hôte Debian 13 vierge. Aucune clé officielle de signature, dépôt de production ni politique de déploiement n'est établie.
- Le laboratoire Docker systemd n'a pas démarré systemd sous les profils de sécurité conservés; aucune affirmation de recette native n'en découle.

## Direction d'architecture validée

Le propriétaire a validé le 03/12/2026 les principes suivants pour les développements : PKI interne et mTLS, canal de contrôle initié uniquement par Orion central vers les sondes, comptes nominatifs, mises à jour d'agent signées et planifiées, progression par canari, rollback et appairage à usage unique. Le canal mTLS est implémenté dans LST-45.

Cette validation ne fixe pas les paramètres d'exploitation. Restent à approuver avant tout déploiement : propriétaire et mode de garde de la clé de signature, dépôt et hôtes/ports autorisés, cadence et fenêtre des mises à jour, politique de patch Debian, taille/durée du canari et seuils d'arrêt, seuils de santé et durées de conservation. Aucun secret, dépôt, service, règle réseau ou automatisation de mise à jour n'est créé par cette décision.

## Architecture proposée

### Chaîne de publication

1. Construire le paquet à partir d'une révision Git identifiée dans un environnement de build isolé.
2. Produire un manifeste avec version, commit, architecture, dépendances et empreinte SHA-256.
3. Faire signer le paquet et le manifeste par une clé de publication détenue hors CI et dont la procédure de rotation/révocation est documentée.
4. Promouvoir l'artefact de test vers un dépôt approuvé après revue; ne pas récupérer des paquets arbitraires depuis la sonde.
5. Le central demande à une sonde appairée de vérifier une mise à jour disponible. La sonde ne contacte pas le central et n'initie aucun canal de contrôle.
6. La sonde télécharge depuis un dépôt explicitement autorisé ou reçoit l'artefact par un canal initié par le central; vérifie signature, empreinte, version et compatibilité avant installation.

Le choix entre téléchargement depuis dépôt et transfert central de l'artefact reste à décider en fonction des flux réseau autorisés. Ne pas ajouter de flux entrant d'administration depuis des réseaux tiers.

### Application, canari et reprise

- Un déploiement exige une version explicitement approuvée, une fenêtre, une sonde canari et une stratégie de progression.
- Précondition : sauvegarder la configuration et l'état persistent de la sonde selon une procédure séparée; ne jamais copier une clé privée vers les journaux ou les rapports.
- Appliquer le paquet avec le gestionnaire Debian, puis contrôler l'état systemd, la version/capacité déclarée et une requête santé HTTPS initiée par Orion.
- Arrêter la progression si le service ne redémarre pas, si l'identité TLS change sans approbation ou si la sonde ne confirme pas sa version attendue.
- Le rollback doit réinstaller la version précédente signée et restaurer uniquement les fichiers explicitement sauvegardés. Les formats d'état doivent rester rétrocompatibles ou fournir une migration réversible.
- Une mise à jour ne doit jamais purger la file persistante de résultats, les tâches ni les certificats.

### Patching et durcissement hôte

- Distinguer paquets Orion, dépendances applicatives et correctifs Debian. Chaque lot a une version, une provenance, un contrôle de signature, une fenêtre et un résultat de santé.
- Inventorier les paquets requis et proposer les mises à jour; l'application automatique des correctifs OS est une décision d'exploitation encore ouverte.
- Garder le service non privilégié, les permissions de fichiers minimales, l'accès réseau sortant limité aux dépôts approuvés et aux cibles autorisées, et l'accès central uniquement par la direction centrale → sonde.
- Ne pas accorder Docker, sudo général, capacités réseau ou accès en écriture au système au compte de service.
- Séparer clé d'administration, identité TLS de la sonde, secrets d'appairage et clé de signature des paquets.

### Supervision, ressources et secrets

- Superviser l'état systemd, la version, le dernier heartbeat central, les capacités et la profondeur de la file persistante.
- Échantillonner CPU, mémoire, espace disque, durée des tâches et volume de résultats avec quotas et périodes de conservation définis avant production.
- Ne transmettre que des métriques et états expurgés; aucune clé, jeton, configuration complète ou résultat d'analyse sensible dans les journaux.
- Le comportement en panne réseau est local : conserver les événements non acquittés, borner l'espace et reprendre l'envoi quand Orion rétablit la connexion.
- Les seuils de ressources et la durée de conservation sont à mesurer sur la recette Debian native, non à inventer à partir d'un conteneur.

## Séquence de déploiement cible

1. Vérifier signature, provenance, compatibilité OS/architecture et capacité de rollback.
2. Enregistrer l'état de santé/version de la sonde et préserver ses données persistantes.
3. Appliquer sur une sonde canari isolée avec un accès de récupération local.
4. Vérifier service systemd, API TLS, capacités, file et collecte/ack d'un résultat synthétique autorisé.
5. Observer pendant une période décidée par l'exploitant.
6. Étendre par lots bornés; arrêter à la première anomalie.
7. Si besoin, réinstaller la version précédente signée, redémarrer, vérifier identité et données, puis confirmer l'état central.

## Contrôles et preuves à fournir avant réalisation

- Debian 13 vierge : installation, démarrage, arrêt, redémarrage, exécution non privilégiée, upgrade et rollback.
- Paquet altéré, signature absente/invalide, version downgrade et dépendance manquante : refus sans divulgation de secret.
- Coupure réseau pendant téléchargement et pendant collecte; reprise idempotente et absence de perte ou double traitement.
- Capacité CPU/mémoire/disque, journaux expurgés, permissions et vérification de signature.
- Décisions propriétaire requises : clé de publication et custodien, dépôt autorisé, canal de mise à jour, politiques de patch Debian, fenêtre/canari, seuils et rétention.

## Limites de ce livrable

Ce document est un plan, pas un composant opérationnel. Aucun dépôt, clé, service, pare-feu, hôte, paquet installé ni mécanisme automatique n'a été changé. Le plan ne remplace pas la recette système native exigée par LST-40.
