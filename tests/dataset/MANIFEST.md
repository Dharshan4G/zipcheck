# JobGuard synthetic test dataset

Every file here is HARMLESS and synthetic. Programs and DLLs are PE header stubs with zero
sections (Windows will not load them) containing the text 'JOBGUARD SYNTHETIC TEST FILE'.
No live malware is included.

| File | Description | Expected classification | Key rules |
|---|---|---|---|
| `01_normal_document.pdf` | A normal, static PDF document. | Informational |  |
| `02_normal_recruitment_pack.zip` | Recruitment archive containing only PDFs and a text file. | Informational | JG-G07 |
| `03_zip_with_executable.zip` | Archive with a program and a README; not recruitment-themed. | Medium | JG-C02 |
| `04a_Offer_Letter.pdf.exe` | Program with a double extension (.pdf.exe). | High | JG-C04, JG-C05 |
| `04b_Candidate_Resume.pdf` | Program disguised with a .pdf extension (content is PE). | High | JG-C03 |
| `05_nested_archive.zip` | Three levels of ZIP nesting hiding a double-extension program. | High | JG-A11, JG-C04, JG-C01 |
| `06a_malformed_truncated.zip` | ZIP cut off before its central directory. | Medium | JG-A05 |
| `06b_malformed_bad_offsets.zip` | ZIP whose end record points to the wrong place. | Medium | JG-A05 |
| `06c_malformed_bad_crc.zip` | ZIP entry with a wrong CRC-32. | Medium | JG-A13 |
| `07_path_traversal.zip` | Entries that try to escape the extraction folder. | High | JG-A01, JG-A02 |
| `08a_decompression_bomb.zip` | 300 MiB of zeros compressed to a few hundred KiB (ratio > 1000:1). | High | JG-A03 |
| `08b_lying_size_header.zip` | Entry declares 4 KiB but inflates to 20 MiB. | High | JG-A04 |
| `09_incident/EXP_Role_Information_Document_20261211.zip` | Recruitment-themed ZIP with EXE + decoy PDF + side-loading DLLs (incident replica, harmless). | High | JG-C01, JG-C05, JG-G02, JG-G03, JG-G04, JG-G05 |
| `09_incident/EXP_Role_Information_Document_extracted/EXP_Role_Information_Document.exe` | Extracted incident EXE. | High | JG-G02 |
| `09_incident/EXP_Role_Information_Document_extracted/EXP_Role_Information_Document.pdf` | Extracted decoy PDF. | Medium |  |
| `09_incident/EXP_Role_Information_Document_extracted/AppvIsvSubsystems32.dll` | Extracted DLL. | High | JG-G02, JG-G03 |
| `09_incident/EXP_Role_Information_Document_extracted/msvcp140.dll` | Extracted DLL. | High |  |
| `09_incident/EXP_Role_Information_Document_extracted/vcruntime140.dll` | Extracted DLL. | High |  |
| `10a_password_protected.zip` | Entry flagged as encrypted (cannot be inspected). | High | JG-A06, JG-C04 |
| `10b_rtlo_filename.zip` | Right-to-left override hides the .exe extension. | High | JG-C06 |
| `10c_script_and_active_pdf.zip` | Script file and a PDF with an OpenAction/JavaScript. | High | JG-C08, JG-C10 |
