# Minifiltre Windows SAFELY AI — audit x64

## État réel

Le premier incrément natif est présent et compilé. `Driver.c` enregistre un minifiltre Filter Manager, s’attache uniquement aux volumes NTFS, observe les créations de fichiers réussies, essaie de joindre le nom normalisé et envoie un événement de taille fixe au port `\\SafelyAIFilePort`. Le service .NET reçoit ces messages et les écrit au niveau Debug.

Ce pilote est **audit seulement** : il ne refuse, ne retarde et ne modifie aucune opération fichier. L’envoi noyau est sans attente (`FltSendMessage` avec timeout nul); si le service n’est pas connecté ou ne lit pas, l’événement peut être perdu. Le protocole est versionné, borné et le service rejette les tailles ou versions inconnues. Seul le premier événement de création est couvert; il ne s’agit pas d’un antivirus à l’accès.

Le `.sys` x64 Debug et son catalogue ont été produits avec succès sur le poste de développement. `Inf2Cat` a validé le paquet INF sans erreur ni avertissement. Ces résultats ne prouvent pas que le filtre peut être installé, chargé ou fonctionner sans incident dans Windows. Le catalogue n’est pas signé, et le pilote n’a pas été installé ni chargé sur ce PC.

## Compilation et pré-vérification

Depuis la racine du dépôt, dans PowerShell :

```powershell
powershell -ExecutionPolicy Bypass -File scripts\Test-MinifilterPrerequisites.ps1
powershell -ExecutionPolicy Bypass -File scripts\Build-Minifilter.ps1 -Configuration Debug
```

Le script de build utilise MSVC x64, les en-têtes et bibliothèques WDK 10.0.26100.0, puis Inf2Cat. Les fichiers générés vont dans `artifacts\minifilter\Debug`. Il ne modifie ni BCD, ni Secure Boot, ni l’installation des pilotes. Pour produire un autre niveau de build, remplacer `Debug` par `Release`.

Le projet Visual Studio natif `SafelyAI.Minifilter.vcxproj` accompagne le pilote. L’environnement présent n’avait pas enregistré le toolset WDK `WindowsKernelModeDriver10.0` dans MSBuild, donc le script ci-dessus est la voie de compilation vérifiée sur ce poste.

## Étape d’essai obligatoire

Ne pas installer ce paquet sur le PC principal. Les prochains essais doivent se faire dans une machine virtuelle Windows jetable avec instantané, en démarrage normal et avec Secure Boot/HVCI conservés. Confirmer dans cette VM le démarrage/arrêt, l’attachement aux volumes cibles, la connexion du service, les noms absents ou tronqués, la déconnexion pendant des événements et l’absence de blocage des opérations fichiers. Tester aussi une désinstallation et le retour à l’instantané.

L’altitude `385250` dans l’INF n’est qu’un emplacement de test pour une VM isolée; elle n’est ni réservée ni affectée à SAFELY AI. Une altitude Microsoft attribuée est requise avant une distribution. Le paquet est destiné à la validation, pas aux utilisateurs.

## Limites et prochaines étapes

Avant toute interception bloquante, il faudra concevoir une file d’attente annulable, des délais, une politique de panne, une association stable entre les octets analysés et l’objet fichier ouvert, des protections contre la récursion du scanner, ainsi que la gestion des fichiers système, opérations de pagination, renommages, hard links, OneDrive et volumes réseau. Le service doit alors répondre à des demandes vérifiables sans exécuter l’IA ou l’analyse de contenu dans le noyau.

Après ces développements : tests en VM sur plusieurs versions Windows, revue sécurité, procédure de récupération, audit de performance, signature et soumission matérielle Microsoft appropriée. Le minifiltre actuel ne remplace pas Microsoft Defender; garder Defender activé.

## Références Microsoft

- [Présentation des minifiltres](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/about-file-system-minifilter-drivers)
- [Exemple Scanner Microsoft](https://github.com/microsoft/Windows-driver-samples/tree/main/filesys/miniFilter/scanner)
- [FltSendMessage et les délais](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/fltkernel/nf-fltkernel-fltsendmessage)
- [FilterGetMessage](https://learn.microsoft.com/en-us/windows/win32/api/fltuser/nf-fltuser-filtergetmessage)
- [Créer l’INF d’un minifiltre](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/creating-an-inf-file-for-a-minifilter-driver)
- [Options de signature des pilotes](https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/driver-signing-offerings)
