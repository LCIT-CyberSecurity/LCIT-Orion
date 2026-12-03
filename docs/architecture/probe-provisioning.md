# Architecture proposée : provisioning initial d'une sonde Orion (LST-45)

> Statut : proposition de conception. Aucun provisioning hôte, changement réseau, appairage, compte SSH ou certificat n'a été appliqué. La mise en service réelle attend la recette Debian 13/systemd et les décisions d'exploitation.

## Invariants

- Debian 13 minimale avec service Orion Probe systemd natif et compte de service non privilégié.
- Configuration initiale locale via console/SSH d'administration ou fichier de réponses protégé; aucune WebUI sur la sonde.
- IPv4 activée par défaut; IPv6 ne doit pas être activée sur les interfaces de contrôle sans décision et recette explicites.
- Trois identités séparées : comptes nominatifs d'administrateurs humains, compte système du service et identité TLS de la sonde.
- Orion central initie les connexions HTTPS mTLS de contrôle et d'appairage vers la sonde. La sonde exige un certificat client signé par la PKI interne configurée localement; elle n'établit aucune session de contrôle vers Orion.
- Les sondes ne lancent des mesures que sur les cibles et périmètres explicitement autorisés.

## Parcours de provisioning proposé

### 1. Inventaire préalable sans changement

Afficher interfaces, adresses et routes effectives, gestionnaire réseau présent, hostname, horloge et état du paquet. Ne pas modifier le réseau avant confirmation de l'interface et disponibilité d'une console de récupération. Ne pas superposer systemd-networkd, ifupdown ou NetworkManager.

### 2. Validation de la configuration

Un outil local doit prendre les champs suivants, soit interactivement, soit dans un fichier de réponses protégé :

- hostname, nom affiché, identifiant stable, zone/site facultatif;
- interface réseau et DHCP ou IPv4 statique, préfixe CIDR, passerelle, DNS primaire/secondaire et suffixe facultatif;
- comptes nominatifs, clés publiques SSH et activation/révocation de chaque compte;
- IPv4 d'écoute et port HTTPS de la sonde;
- certificat, clé TLS et preuve d'identité à transmettre à Orion par canal distinct;
- réseaux autorisés pour les mesures, distincts des adresses de contrôle;
- code d'enrôlement aléatoire, à durée courte, usage unique et stocké uniquement sous forme hachée.

Avant application, l'outil doit vérifier cohérence adresse/préfixe/passerelle, absence de conflit détectable, écoute sur IPv4, droits de fichiers, certificat/clé correspondants, expiration du code, absence de champs inconnus et validation des CIDR. L'aperçu ne contient aucun secret.

### 3. Application avec récupération

Appliquer un seul propriétaire de la configuration réseau choisi par l'administrateur après inventaire. Avant modification, sauvegarder les seuls fichiers gérés et enregistrer routes/adresses initiales. Appliquer et tester IPv4, passerelle, DNS et connectivité; en cas d'échec, restaurer automatiquement la configuration sauvegardée ou fournir une procédure console locale. Ne jamais rendre le système inaccessible par une opération SSH non récupérable.

Créer/mettre à jour les comptes nominatifs sans activer SSH root. Vérifier qu'au moins un compte autorisé demeure utilisable avant révocation d'un autre. Les clés privées ne sont jamais générées ou copiées dans un fichier de réponse; seules les clés publiques sont enregistrées.

### 4. Activation du service

Installer le paquet approuvé, vérifier provenance et empreinte, puis créer la configuration système protégée et l'identité TLS. Le service démarre seulement après contrôle de la propriété et des permissions, de la présence des moteurs retenus, de l'écoute IPv4, de l'authentification obligatoire et des limites locales de cibles/concurrence/durée.

Le service ne reçoit pas sudo général, Docker, capacité réseau ou écriture sur le système. Les exceptions nécessaires à ICMP ou L2 doivent rester bornées et activées uniquement après décision distincte; elles ne font pas partie du provisioning par défaut.

### 5. Appairage initié par Orion

1. L'opérateur vérifie hors bande l'empreinte TLS et renseigne l'adresse IPv4/port dans Orion.
2. Un administrateur Orion autorisé lance l'appairage; Orion établit mTLS vers la sonde, la sonde valide la chaîne du certificat client par sa CA interne, Orion vérifie le certificat serveur enregistré, puis fournit le code éphémère à usage unique.
3. La sonde invalide le code et conserve l'identité opérationnelle minimale; Orion enregistre la sonde et sa zone.
4. Orion vérifie santé et capacités, puis affiche l'état opérationnel uniquement après succès.
5. Les événements d'audit contiennent acteur, sonde, résultat et horodatage, jamais les codes ou clés.

Aucun callback, polling vers Orion ni canal de contrôle sortant de la sonde n'est ajouté. Les mesures sortantes vers les cibles autorisées sont un flux distinct. Le certificat client central et sa clé restent hors base, dans des fichiers protégés montés en lecture seule sur les services Orion qui pilotent les sondes; chaque service utilise une identité distincte délivrée par la PKI interne. Les clés privées ne sont jamais copiées sur les sondes. Le code consomme les chemins de configuration sans modifier `compose.yaml`; leur wiring et les mounts sont soumis à approbation d'infrastructure.

## Révocation et récupération

- Révoquer d'abord la sonde côté Orion; invalider ses jetons et refuser immédiatement les nouvelles tâches.
- Si joignable, Orion envoie la révocation via son canal existant. Si la sonde est indisponible, garder l'état central révoqué jusqu'à une confirmation ou une procédure locale.
- Réinitialisation locale via console/SSH autorisé : sauvegarder la file d'événements, remplacer identité et code d'enrôlement, puis refaire l'appairage.
- En cas d'erreur réseau, restaurer les fichiers sauvegardés depuis console; ne pas désactiver l'authentification ou le pare-feu comme contournement.
- Retrait d'un compte d'administration doit vérifier qu'un autre accès nominal fonctionne avant suppression.

## Validation requise avant réalisation

- Deux déploiements Debian 13 isolés : provisioning vierge, redémarrage, configuration IPv4, comptes distincts, santé HTTPS et appairage.
- Vérification par capture de flux que l'appairage et le pilotage sont uniquement Orion → sonde; aucun flux de contrôle sonde → Orion.
- Cas négatifs : passerelle incohérente, IPv4 en conflit, DNS indisponible, clé publique invalide, certificat serveur non fiable, client sans certificat ou avec chaîne hors CA, code expiré/réutilisé, sonde déjà appairée et tentative d'accès non authentifiée.
- Révocation depuis Orion, révocation d'un compte SSH, retour arrière réseau local et conservation de la file d'événements.
- Décisions propriétaire restantes : choix du gestionnaire réseau retenu, source et gestion des certificats, règles de pare-feu, politique des administrateurs, méthode de bootstrap, adresse d'egress Orion autorisée et accès console de récupération.

## Limites de ce livrable

Ce plan ne fournit pas encore d'outil CLI, de fichier de réponse, de migration réseau ni d'opération d'appairage. Il ne justifie aucune modification sur VM-Integrations, un hôte existant ou la production.
