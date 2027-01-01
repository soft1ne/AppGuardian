# ADR-013 — Sandbox d'exécution des scanners

Statut : **mécanisme prouvé**, intégration en phase 3 ; **validation requise** avant tout SaaS public.

## Décision proposée
gVisor (`runsc`) comme frontière minimale, avec : aucun réseau, UID 65532, aucune capability, `no-new-privileges`,
rootfs et entrées en lecture seule, `/tmp` `noexec`, limites mémoire/CPU/PID et délai.

L'agent ne reçoit **jamais** le socket Docker. Le composant qui lance la sandbox sera donc un service distinct à interface restreinte
(type de scan + identifiants, pas d'argv ni d'image libre). Son choix est une décision de la phase 3.

## Alternatives
- Conteneur `runc` seul : noyau partagé, insuffisant pour des entrées hostiles multi-tenant.
- MicroVM (Firecracker/Kata) : isolation plus forte, mais exige KVM, souvent absent chez les clients On-Premise. À réévaluer pour le SaaS.

## Règle
Si la sandbox est absente, l'agent refuse les entrées non approuvées. Aucun repli silencieux.
