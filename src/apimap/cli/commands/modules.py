"""Offline inspection of the statically registered assessment modules."""

import json

import typer
from rich.text import Text

from apimap.cli.commands.catalog_common import OutputFormat, show_json, show_table
from apimap.cli.output import OutputOptions
from apimap.domain.assessment.modules import (
    BUILTIN_REGISTRY,
    ModuleDeclaration,
    ModuleRegistry,
    OptionContract,
)
from apimap.shared.exceptions import InputError


def _public_summary(declaration: ModuleDeclaration) -> dict[str, object]:
    return {
        "module_id": declaration.module_id,
        "name": declaration.name,
        "version": declaration.version,
        "description": declaration.description,
        "modes": sorted(mode.value for mode in declaration.modes),
        "risk": declaration.risk.name.lower(),
        "capabilities": sorted(capability.value for capability in declaration.capabilities),
    }


def _public_option(option: OptionContract) -> dict[str, object]:
    selection = option.endpoint_selection
    return {
        "key": option.key,
        "type": option.kind,
        "default": (
            [str(identifier) for identifier in option.default]
            if isinstance(option.default, tuple)
            else option.default
        ),
        "minimum": option.minimum,
        "maximum": option.maximum,
        "endpoint_selection": (
            {
                "version": selection.version,
                "max_items": selection.max_items,
                "unique": selection.unique,
                "eligible": "approved GET endpoints selected for the scan",
                "empty": "all eligible endpoints",
            }
            if selection is not None
            else None
        ),
    }


def _public_module(
    declaration: ModuleDeclaration, registry: ModuleRegistry, *, detail: bool = False
) -> dict[str, object]:
    data = _public_summary(declaration)
    try:
        contract = registry.execution_contract(declaration.module_id)
    except ValueError:
        data.update(
            available=False,
            diagnostic="Registered and implementation execution contracts could not be verified.",
        )
        return data
    data.update(available=True, diagnostic=None)
    if detail:
        data.update(
            task_kinds=[kind.value for kind in contract.task_kinds],
            checks=list(contract.checks),
            authentication_required=contract.requires_authentication,
            max_authentication_profiles=contract.max_authentication_profiles,
            options=[
                _public_option(option) for option in sorted(contract.options, key=lambda o: o.key)
            ],
            contract_version=contract.contract_version,
            contract_fingerprint=contract.fingerprint(),
        )
    return data


def _display(value: object) -> Text:
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return Text(", ".join(value) or "—")
    return Text("—" if value is None else str(value))


def create_module_cli(registry: ModuleRegistry = BUILTIN_REGISTRY) -> typer.Typer:
    app = typer.Typer(no_args_is_help=True, rich_markup_mode=None)

    @app.command("list")
    def list_modules(context: typer.Context, format: OutputFormat = "table") -> None:
        """List modules registered in this installation."""
        modules = [_public_module(declaration, registry) for declaration in registry.list()]
        if format == "json":
            show_json(modules=modules)
            return
        options = context.find_object(OutputOptions) or OutputOptions()
        groups = (
            ("ID", "module_id"),
            ("Name", "name"),
            ("Version", "version"),
            ("Description", "description"),
            ("Modes", "modes"),
            ("Risk", "risk"),
            ("Capabilities", "capabilities"),
        )
        show_table(
            options,
            "Assessment modules",
            (*[label for label, _ in groups], "Availability"),
            [
                (
                    *[_display(module[key]) for _, key in groups],
                    Text(
                        "Available"
                        if module["available"]
                        else f"Unavailable. {module['diagnostic']}"
                    ),
                )
                for module in modules
            ],
            always=True,
        )

    @app.command()
    def show(context: typer.Context, module_id: str, format: OutputFormat = "table") -> None:
        """Inspect a module declaration by its registered ID."""
        options = context.find_object(OutputOptions) or OutputOptions()
        try:
            declaration = registry.get(module_id)
        except ValueError:
            raise options.fail(
                InputError("Unknown assessment module ID. Run apimap module list.")
            ) from None
        module = _public_module(declaration, registry, detail=True)
        if format == "json":
            show_json(module=module)
            return
        show_table(
            options,
            "Assessment module",
            ("Field", "Value"),
            [
                (key.replace("_", " ").capitalize(), _display(value))
                for key, value in module.items()
                if key not in {"options", "available", "diagnostic"}
            ],
            always=True,
        )
        if not module["available"]:
            options.console().print(Text(f"Unavailable. {module['diagnostic']}"))
        if module["available"]:
            contract_options = module["options"]
            show_table(
                options,
                "Declared options",
                ("Configuration",),
                [(Text(json.dumps(item, sort_keys=True)),) for item in contract_options]
                if isinstance(contract_options, list) and contract_options
                else [("No options declared",)],
                always=True,
            )

    return app
