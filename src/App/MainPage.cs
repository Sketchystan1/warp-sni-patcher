using Microsoft.Maui;
using Microsoft.Maui.Controls;
using Microsoft.Maui.Graphics;
using WarpPatcher.Core;

namespace WarpPatcher.Maui;

public sealed class MainPage : ContentPage
{
    private readonly UiText _text = new();
    private readonly string _target;
    private readonly Label _hint = new() { FontSize = 13, LineBreakMode = LineBreakMode.WordWrap };
    private readonly Button _language = new() { WidthRequest = 56, HeightRequest = 24, FontSize = 12, Padding = 0, CornerRadius = 3 };
    private readonly CheckBox _masqueCheck = new() { IsChecked = true };
    private readonly CheckBox _registrationCheck = new() { IsChecked = true };
    private readonly CheckBox _zeroTrustCheck = new();
    private readonly Label _masqueLabel = new();
    private readonly Label _registrationLabel = new();
    private readonly Label _zeroTrustLabel = new();
    private readonly Label _zeroTrustHint = new() { FontSize = 12, Margin = new Thickness(0, 6, 0, 0) };
    private readonly Entry _masque = CreateEntry(Defaults.MasqueHost, "masque-hostname");
    private readonly Entry _registration = CreateEntry(Defaults.RegistrationHost, "registration-hostname");
    private readonly Entry _zeroTrust = CreateEntry("", "zero-trust-hostname");
    private readonly Button _restore = CreateButton("restore");
    private readonly Button _patch = CreateButton("patch");
    private readonly Label _logLabel = new() { FontSize = 13 };
    private readonly Editor _log = new()
    {
        AutomationId = "operation-log", IsReadOnly = true, FontSize = 12,
        FontFamily = OperatingSystem.IsWindows() ? "Consolas" : "monospace",
        MinimumHeightRequest = 140, AutoSize = EditorAutoSizeOption.Disabled,
        HorizontalOptions = LayoutOptions.Fill, VerticalOptions = LayoutOptions.Fill
    };
    private readonly Grid _logArea;
    private bool _patched;
    private bool _restoring;
    public bool IsOperationBusy { get; private set; }

    public MainPage()
    {
        Title = "WARP SNI Patcher";
        _target = ReadArgument("--target") ?? Defaults.TargetPath;
        _zeroTrust.Text = ReadArgument("--zt-api") ?? "";
        _zeroTrustCheck.IsChecked = _zeroTrust.Text.Length > 0;
        _masque.Text = ReadArgument("--sni") ?? _masque.Text;
        _registration.Text = ReadArgument("--reg-api") ?? _registration.Text;

        _language.AutomationId = "language";
        _language.Clicked += (_, _) =>
        {
            _text.Russian = !_text.Russian;
            UpdateLanguage();
        };
        _patch.Clicked += async (_, _) => await RunOperationAsync(false);
        _restore.Clicked += async (_, _) => await RunOperationAsync(true);
        _masque.Completed += async (_, _) => await RunOperationAsync(false);
        _registration.Completed += async (_, _) => await RunOperationAsync(false);
        _zeroTrust.Completed += async (_, _) => await RunOperationAsync(false);
        foreach (var check in new[] { _masqueCheck, _registrationCheck, _zeroTrustCheck })
            check.CheckedChanged += (_, _) => { _patched = false; UpdateState(); };
        foreach (var entry in new[] { _masque, _registration, _zeroTrust })
            entry.TextChanged += (_, _) => { _patched = false; UpdateState(); };

        var header = new Grid { ColumnSpacing = 8, Margin = new Thickness(0, 0, 0, 10) };
        header.ColumnDefinitions.Add(new ColumnDefinition(GridLength.Star));
        header.ColumnDefinitions.Add(new ColumnDefinition(GridLength.Auto));
        header.Add(_hint, 0);
        header.Add(_language, 1);

        var fields = new VerticalStackLayout { Spacing = 12 };
        fields.Add(CreateField(_masqueCheck, _masqueLabel, _masque, "masque-selected"));
        fields.Add(CreateField(_registrationCheck, _registrationLabel, _registration, "registration-selected"));
        var zeroTrustField = CreateField(_zeroTrustCheck, _zeroTrustLabel, _zeroTrust, "zero-trust-selected");
        zeroTrustField.Add(_zeroTrustHint);
        fields.Add(zeroTrustField);

        var actions = new HorizontalStackLayout
        {
            Spacing = 8, HorizontalOptions = LayoutOptions.End, Margin = new Thickness(0, 16, 0, 0),
            Children = { _restore, _patch }
        };
        var controls = new VerticalStackLayout { Spacing = 0, Children = { header, fields, actions } };
        _logArea = new Grid { IsVisible = false, RowSpacing = 4, Margin = new Thickness(0, 16, 0, 0) };
        _logArea.RowDefinitions.Add(new RowDefinition(GridLength.Auto));
        _logArea.RowDefinitions.Add(new RowDefinition(GridLength.Star));
        _logArea.Add(_logLabel, 0, 0);
        _logArea.Add(_log, 0, 1);

        var layout = new Grid { Padding = 16 };
        layout.RowDefinitions.Add(new RowDefinition(GridLength.Auto));
        layout.RowDefinitions.Add(new RowDefinition(GridLength.Star));
        layout.Add(controls, 0, 0);
        layout.Add(_logArea, 0, 1);
        Content = layout;
        this.SetAppThemeColor(BackgroundColorProperty, Color.FromArgb("#F3F3F3"), Color.FromArgb("#202020"));
        foreach (var label in new[] { _hint, _masqueLabel, _registrationLabel, _zeroTrustLabel, _zeroTrustHint, _logLabel })
            label.SetAppThemeColor(Label.TextColorProperty, Color.FromArgb("#202020"), Color.FromArgb("#E0E0E0"));
        foreach (var input in new InputView[] { _masque, _registration, _zeroTrust, _log })
        {
            input.SetAppThemeColor(InputView.TextColorProperty, Color.FromArgb("#202020"), Color.FromArgb("#E0E0E0"));
            input.SetAppThemeColor(VisualElement.BackgroundColorProperty, Colors.White, Color.FromArgb("#2B2B2B"));
        }
        UpdateLanguage();
        UpdateState();
    }

    private static Entry CreateEntry(string text, string automationId) => new()
    {
        Text = text, AutomationId = automationId, FontSize = 13,
        HeightRequest = 28, MinimumHeightRequest = 26,
        IsSpellCheckEnabled = false, IsTextPredictionEnabled = false,
        Keyboard = Keyboard.Plain, ClearButtonVisibility = ClearButtonVisibility.Never
    };

    private static Button CreateButton(string automationId) => new()
    {
        AutomationId = automationId, WidthRequest = 130, HeightRequest = 30,
        FontSize = 13, Padding = 0, CornerRadius = 3
    };

    private static VerticalStackLayout CreateField(CheckBox check, Label label, Entry entry, string automationId)
    {
        check.AutomationId = automationId;
        check.WidthRequest = 20;
        check.HeightRequest = 20;
        label.FontSize = 13;
        label.VerticalTextAlignment = TextAlignment.Center;
        var toggle = new TapGestureRecognizer();
        toggle.Tapped += (_, _) => { if (check.IsEnabled) check.IsChecked = !check.IsChecked; };
        label.GestureRecognizers.Add(toggle);
        var caption = new HorizontalStackLayout { Spacing = 6, HeightRequest = 22, Children = { check, label } };
        return new VerticalStackLayout { Spacing = 4, Children = { caption, entry } };
    }

    private void UpdateLanguage()
    {
        _hint.Text = _text.Hint;
        _language.Text = _text.Russian ? "РУ ▾" : "EN ▾";
        _masqueLabel.Text = _text.Masque;
        _registrationLabel.Text = _text.Registration;
        _zeroTrustLabel.Text = _text.ZeroTrust;
        _zeroTrustHint.Text = _text.ZeroTrustHint;
        _logLabel.Text = _text.Log;
        SemanticProperties.SetDescription(_masqueCheck, _text.Masque);
        SemanticProperties.SetDescription(_registrationCheck, _text.Registration);
        SemanticProperties.SetDescription(_zeroTrustCheck, _text.ZeroTrust);
        UpdateState();
        if (Window is not null && !IsOperationBusy)
            Window.Height = Math.Max(Window.Height, _text.Russian ? 450 : 412);
    }

    private void UpdateState()
    {
        _masque.IsEnabled = !IsOperationBusy && _masqueCheck.IsChecked;
        _registration.IsEnabled = !IsOperationBusy && _registrationCheck.IsChecked;
        _zeroTrust.IsEnabled = !IsOperationBusy && _zeroTrustCheck.IsChecked;
        _masqueCheck.IsEnabled = _registrationCheck.IsEnabled = _zeroTrustCheck.IsEnabled = !IsOperationBusy;
        _language.IsEnabled = !IsOperationBusy;
        _patch.IsEnabled = !IsOperationBusy && (_masqueCheck.IsChecked || _registrationCheck.IsChecked || _zeroTrustCheck.IsChecked);
        _restore.IsEnabled = !IsOperationBusy;
        _restore.IsVisible = File.Exists(_target + ".bak");
        _restore.Text = IsOperationBusy && _restoring ? _text.Restoring : _text.Restore;
        _patch.Text = IsOperationBusy && !_restoring ? _text.Patching : _patched ? _text.Patched : _text.Patch;
    }

    private async Task RunOperationAsync(bool restore)
    {
        if (IsOperationBusy) return;
        var options = new PatchOptions
        {
            TargetPath = _target,
            MasqueHost = _masqueCheck.IsChecked ? _masque.Text.Trim() : null,
            RegistrationHost = _registrationCheck.IsChecked ? _registration.Text.Trim() : null,
            ZeroTrustHost = _zeroTrustCheck.IsChecked
                ? string.IsNullOrWhiteSpace(_zeroTrust.Text) ? _registration.Text.Trim() : _zeroTrust.Text.Trim()
                : null
        };
        IsOperationBusy = true;
        _restoring = restore;
        _log.Text = "";
        _logArea.IsVisible = true;
        if (Window is not null) Window.Height = Math.Max(Window.Height, _text.Russian ? 640 : 600);
        UpdateState();
        try
        {
            var operation = new WarpService(AppendLog).RunAsync(options, restore);
            App.ActiveOperation = operation;
            await operation;
            _patched = !restore;
        }
        catch (Exception exception)
        {
            AppendLog("[!] " + exception.Message);
        }
        finally
        {
            App.ActiveOperation = null;
            IsOperationBusy = false;
            UpdateState();
        }
    }

    private void AppendLog(string line) => Dispatcher.Dispatch(() =>
    {
        _log.Text += _text.TranslateLog(line) + Environment.NewLine;
#if !LINUX_GTK
        _log.CursorPosition = _log.Text.Length;
#endif
    });

    internal static string? ReadArgument(string name)
    {
        var args = Environment.GetCommandLineArgs();
        for (var index = 1; index + 1 < args.Length; index++)
            if (args[index] == name) return args[index + 1];
        return null;
    }
}
