using WarpPatcher.Core;
using WarpPatcher.Cli;

try
{
    PeTests.Run();
    ElfTests.Run();
    MachOTests.Run();
    FileTransactionTests.Run();
    await CliTests.RunAsync();
    Console.WriteLine("All managed binary, file transaction, and CLI tests passed.");
    return 0;
}
catch (Exception error)
{
    Console.Error.WriteLine(error);
    return 1;
}
