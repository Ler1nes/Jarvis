# escape=`
ARG WINDOWS_VERSION=ltsc2022

FROM mcr.microsoft.com/windows/servercore:${WINDOWS_VERSION} AS builder

SHELL ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", "$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue';"]

RUN Set-ExecutionPolicy Bypass -Scope Process -Force; `
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072; `
    iex ((New-Object System.Net.WebClient).DownloadString('https://community.chocolatey.org/install.ps1')); `
    $env:Path = [Environment]::GetEnvironmentVariable('Path','Machine') + ';' + [Environment]::GetEnvironmentVariable('Path','User'); `
    choco install -y cmake visualstudio2022buildtools visualstudio2022-workload-vctools --no-progress

WORKDIR C:\src
COPY . .

RUN $env:Path = [Environment]::GetEnvironmentVariable('Path','Machine') + ';' + [Environment]::GetEnvironmentVariable('Path','User'); `
    cmake -S C:\src -B C:\build -G "Visual Studio 17 2022" -A x64 -DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded; `
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; `
    cmake --build C:\build --config Release --parallel; `
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

FROM mcr.microsoft.com/windows/servercore:${WINDOWS_VERSION}

ARG JARVIS_VERSION=1.0.0
LABEL org.opencontainers.image.title="Jarvis" `
      org.opencontainers.image.description="Jarvis security platform" `
      org.opencontainers.image.version="${JARVIS_VERSION}"

WORKDIR C:\jarvis
COPY --from=builder C:\build\Release\jarvis.exe C:\jarvis\jarvis.exe
COPY config\jarvis.yaml C:\jarvis\config\jarvis.yaml

RUN mkdir C:\jarvis\logs C:\var\lib\jarvis C:\tmp\jarvis C:\opt\jarvis\models C:\opt\jarvis\playbooks; `
    icacls C:\jarvis /grant '*S-1-5-93-2-1:(OI)(CI)M' /T /C | Out-Null; `
    icacls C:\var\lib\jarvis /grant '*S-1-5-93-2-1:(OI)(CI)M' /T /C | Out-Null; `
    icacls C:\tmp\jarvis /grant '*S-1-5-93-2-1:(OI)(CI)M' /T /C | Out-Null; `
    icacls C:\opt\jarvis /grant '*S-1-5-93-2-1:(OI)(CI)M' /T /C | Out-Null

USER ContainerUser

EXPOSE 8080 8081

ENTRYPOINT ["C:\\jarvis\\jarvis.exe"]
CMD ["--config", "C:\\jarvis\\config\\jarvis.yaml"]
