# SA Viewer VMSA list

Publishes `vmsa.json` (VMware security advisories naming ESXi or vCenter, 2022 onward) for the Security Assessment Viewer.

## One-time setup (about 5 minutes)
1. Create a **public** GitHub repository named `sa-viewer-vmsa` and upload everything in this folder (keep the `.github` folder).
2. Repository **Settings > Pages > Build and deployment > Source: GitHub Actions**.
3. **Actions > Update VMSA list > Run workflow**. When it finishes, `https://<your-user>.github.io/sa-viewer-vmsa/vmsa.json` serves the list. It then refreshes daily.
4. If your user name is not `sgj001`, change `VMSA_URL` near the top of the viewer script to your address.

If Broadcom ever refuses the download or changes its response, the job fails, nothing is published, and the last good file stays online. The viewer falls back to its built-in snapshot either way.

`python3 build_vmsa.py --out site/vmsa.json` runs the same step on your own computer.
