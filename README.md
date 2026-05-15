# Process Injector

A Windows C++ DLL injector with an ImGui and DirectX 11 interface. It enumerates running processes, lets you search and select a process, choose a DLL, and shows status output for the injection attempt.

> This project is for authorized Windows internals learning, lab testing, and development work on systems and processes you own or have explicit permission to use. Do not use it to access, alter, or interfere with third-party systems or protected software.

## Demo

<video src="vid.mp4" controls width="100%" title="Process Injector demo"></video>

If the embedded player does not appear on GitHub, open [vid.mp4](vid.mp4).

## Download

Download the latest prebuilt `injector.exe` from this repository's GitHub Releases page.

Current local release asset:

- `x64/Debug/injector.exe`
- SHA-256: `A7185CC81B87EBEE3DF0797E2068D6A3D39AA945CBA841FAE3E80FD8953EDA9A`

## Features

- Dark ImGui and DirectX 11 Windows interface
- Process list with search and refresh
- DLL file picker
- Status log for success and failure messages
- Win32 and x64 Visual Studio configurations

## Requirements

- Windows 10 or Windows 11
- Visual Studio with the Desktop development with C++ workload
- Windows 10 SDK
- Project toolset configured as `v145`

## Build

Open `injector.slnx` in Visual Studio, select `x64` and `Debug` or `Release`, then build the solution.

Expected debug output:

```text
x64/Debug/injector.exe
```

## Usage

1. Run the app in an authorized local test environment.
2. Select a process you own or have permission to test.
3. Browse for a DLL built for the same architecture as the target process.
4. Click `INJECT` and read the log output.

## Troubleshooting

- If opening the process fails, run the app from an elevated prompt or choose a process that allows user-level access.
- Match architectures: a 64-bit build should use a 64-bit target process and 64-bit DLL.
- Security tools may warn about this project because DLL injection is a sensitive behavior.

## Release Checklist

1. Build the executable you want to publish.
2. Create a GitHub Release.
3. Upload `x64/Debug/injector.exe` as a release asset named `injector.exe`.
4. Keep `vid.mp4` in the repository, or replace the demo link with a GitHub-hosted video attachment URL after uploading the video in GitHub's web editor.
