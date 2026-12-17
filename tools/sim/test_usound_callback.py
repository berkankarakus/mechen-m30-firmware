import struct
import unittest

from kernel_ops import (
    KIND_BANK,
    KIND_RESIDENT,
    KIND_ROM,
    KIND_XSYS,
    OP_COPY_REGISTRY_CREATE,
    OP_COPY_REGISTRY_DELETE,
    OP_DEBUG_PRINT,
    OP_IRQ_FREE,
    OP_IRQ_REQUEST,
    OP_SHM_ATTACH,
    OP_SHM_CREATE,
    OP_SHM_DELETE,
    OP_TASK_CREATE,
)
from test_kernel_ops import load_kernel, load_ker_xsys
from usound_callback import (
    FirmwareBreak0Boundary,
    KERNEL_MODULE_ID,
    LIBC_MEMCPY,
    LIBC_MEMSET,
    LIBC_MODULE_ID,
    MODULE_40_ID,
    UDISK_MODULE_ID,
    Break0ExceptionContext,
    UsoundCallbackBoundary,
)


class ByteMemory:
    def __init__(self) -> None:
        self._bytes: dict[int, int] = {}

    def read(self, address: int, size: int) -> bytes:
        return bytes(self._bytes.get(address + offset, 0) for offset in range(size))

    def write(self, address: int, data: bytes) -> None:
        for offset, value in enumerate(data):
            self._bytes[address + offset] = value


class UsoundCallbackBoundaryTests(unittest.TestCase):
    def test_irq_id_0a_release_allows_a_second_callback_in_composed_model(self) -> None:
        boundary = UsoundCallbackBoundary(kernel_image=load_kernel())

        udisk_request = boundary.trap(
            KERNEL_MODULE_ID,
            (0x0A, 0xBFC30D15, 0, OP_IRQ_REQUEST),
        )
        competing_usound_request = boundary.trap(
            KERNEL_MODULE_ID,
            (0x0A, 0xBFC31115, 0, OP_IRQ_REQUEST),
        )
        self.assertEqual(udisk_request.kernel_event.result, 0)
        self.assertEqual(udisk_request.kernel_event.irq_event.mask, 1 << 0x0A)
        self.assertEqual(competing_usound_request.kernel_event.result, 0xFFFFFFFF)
        self.assertEqual(
            boundary.kernel_irq_registry.callback(0x0A),
            0xBFC30D15,
        )

        udisk_release = boundary.trap(
            KERNEL_MODULE_ID,
            (0x0A, 0, 0, OP_IRQ_FREE),
        )
        self.assertEqual(udisk_release.kernel_event.result, 0)
        self.assertEqual(udisk_release.kernel_event.irq_event.mask, 0)

        usound_request_after_release = boundary.trap(
            KERNEL_MODULE_ID,
            (0x0A, 0xBFC31115, 0, OP_IRQ_REQUEST),
        )

        self.assertEqual(usound_request_after_release.kernel_event.result, 0)
        self.assertEqual(
            boundary.kernel_irq_registry.callback(0x0A),
            0xBFC31115,
        )
        self.assertTrue(
            all(
                "dispatcher-binding=inference" in call.kernel_event.label
                for call in boundary.calls
            )
        )

    def test_verified_kernel_copy_registry_records_requests_without_memory_effects(self) -> None:
        boundary = UsoundCallbackBoundary(kernel_image=load_kernel())

        create = boundary.trap(
            KERNEL_MODULE_ID,
            (0x23, 0x10001000, 4, OP_COPY_REGISTRY_CREATE),
        )
        delete = boundary.trap(
            KERNEL_MODULE_ID,
            (0x23, 0, 0, OP_COPY_REGISTRY_DELETE),
        )

        self.assertEqual(create.kernel_event.label,
            "synthetic=copy-registry-create-copy-request")
        self.assertEqual(create.kernel_event.result, 0x10001004)
        self.assertEqual(
            (
                create.kernel_event.copy_request.source_pointer,
                create.kernel_event.copy_request.destination_pointer,
                create.kernel_event.copy_request.length,
            ),
            (0x10001000, 0x10001004, 4),
        )
        self.assertEqual(delete.kernel_event.label, "synthetic=copy-registry-delete")
        self.assertEqual(delete.kernel_event.result, 0)
        self.assertEqual(boundary.kernel_copy_registry.slots(), (None,) * 4)
        self.assertTrue(all(call.kernel_event.label.startswith("synthetic=")
            for call in boundary.calls))

        with self.assertRaises(NotImplementedError):
            boundary.service_effect(create)

    def test_verified_kernel_image_routes_shared_memory_calls(self) -> None:
        boundary = UsoundCallbackBoundary(kernel_image=load_kernel())

        create = boundary.trap(KERNEL_MODULE_ID, (3, 0x10001000, 0xF0, OP_SHM_CREATE))
        attach = boundary.trap(KERNEL_MODULE_ID, (3, 0, 0, OP_SHM_ATTACH))
        delete = boundary.trap(KERNEL_MODULE_ID, (3, 0, 0, OP_SHM_DELETE))
        missing = boundary.trap(KERNEL_MODULE_ID, (3, 0, 0, OP_SHM_ATTACH))

        self.assertEqual(create.kernel_event.result, 0)
        self.assertEqual(create.kernel_event.pointer, 0x1F189175)
        self.assertEqual(attach.kernel_event.result, 0x10001000)
        self.assertEqual(delete.kernel_event.result, 0)
        self.assertEqual(missing.kernel_event.result, 0)
        self.assertEqual(boundary.kernel_registry.attach(3), 0)
        self.assertTrue(all(call.kernel_event.label.startswith("synthetic=") for call in boundary.calls))

        with self.assertRaises(NotImplementedError):
            boundary.service_effect(create)

    def test_unmodeled_selector_and_unconfigured_kernel_do_not_synthesize_results(self) -> None:
        verified = UsoundCallbackBoundary(kernel_image=load_kernel())
        unconfigured = UsoundCallbackBoundary()

        hole = verified.trap(KERNEL_MODULE_ID, (0, 0, 0, 0x3E)).kernel_event

        self.assertEqual(hole.label, "unresolved=hole")
        self.assertIsNone(hole.result)
        self.assertIsNone(unconfigured.trap(KERNEL_MODULE_ID, (3, 0, 0, OP_SHM_ATTACH)).kernel_event)
        self.assertEqual(verified.kernel_registry.slots(), (None,) * 8)

    def test_every_rom_entry_has_an_explicit_synthetic_zero_response(self) -> None:
        boundary = UsoundCallbackBoundary(kernel_image=load_kernel())
        rom_entries = [entry for entry in boundary.kernel_entries if entry.kind == KIND_ROM]

        self.assertEqual(len(rom_entries), 29)

        for entry in rom_entries:
            event = boundary.trap(KERNEL_MODULE_ID, (1, 2, 3, entry.index)).kernel_event

            self.assertEqual(event.label, "synthetic=rom-zero")
            self.assertEqual(event.result, 0)
            self.assertEqual(event.pointer, entry.pointer)

        self.assertEqual(boundary.kernel_registry.slots(), (None,) * 8)

    def test_other_bank_and_resident_entries_expose_real_target_without_result(self) -> None:
        boundary = UsoundCallbackBoundary(kernel_image=load_kernel())
        modeled = {
            OP_IRQ_REQUEST,
            OP_IRQ_FREE,
            OP_SHM_CREATE,
            OP_SHM_DELETE,
            OP_SHM_ATTACH,
            OP_TASK_CREATE,
            OP_DEBUG_PRINT,
        }
        bank = next(entry for entry in boundary.kernel_entries if entry.kind == KIND_BANK and entry.index not in modeled)
        resident = next(entry for entry in boundary.kernel_entries if entry.kind == KIND_RESIDENT and entry.index not in modeled)

        bank_event = boundary.trap(KERNEL_MODULE_ID, (0, 0, 0, bank.index)).kernel_event
        resident_event = boundary.trap(KERNEL_MODULE_ID, (0, 0, 0, resident.index)).kernel_event

        self.assertEqual(bank_event.label, "observed=bank-target")
        self.assertEqual(bank_event.far, bank.far)
        self.assertEqual(resident_event.label, "observed=resident-target")
        self.assertEqual(resident_event.pointer, resident.pointer)
        self.assertIsNone(bank_event.result)
        self.assertIsNone(resident_event.result)

    def test_vm_record_handlers_are_exposed_without_synthetic_results(self) -> None:
        boundary = UsoundCallbackBoundary(
            kernel_image=load_kernel(),
            ker_xsys_image=load_ker_xsys(),
        )

        read_event = boundary.trap(KERNEL_MODULE_ID, (0, 0, 0, 0x12)).kernel_event
        write_event = boundary.trap(KERNEL_MODULE_ID, (0, 0, 0, 0x13)).kernel_event

        self.assertEqual(read_event.kind, KIND_XSYS)
        self.assertEqual(write_event.kind, KIND_XSYS)
        self.assertEqual(read_event.pointer, 0xBFC19BAD)
        self.assertEqual(write_event.pointer, 0xBFC19CBD)
        self.assertEqual(read_event.label, "observed=ker-xsys-target")
        self.assertEqual(write_event.label, "observed=ker-xsys-target")
        self.assertIsNone(read_event.result)
        self.assertIsNone(write_event.result)

    def test_task_record_is_decoded_only_when_caller_supplies_its_bytes(self) -> None:
        boundary = UsoundCallbackBoundary(kernel_image=load_kernel())
        raw = struct.pack("<IIIH", 0xBFC27735, 0x9FC21B08, 0x9FC1BDF0, 0x4B0)

        observed = boundary.trap(
            KERNEL_MODULE_ID,
            (0x9FC27F00, 0x103, 0x1FF, OP_TASK_CREATE),
            task_record=raw,
        ).kernel_event
        unknown = boundary.trap(
            KERNEL_MODULE_ID,
            (0x9FC27F00, 3, 0xFF, OP_TASK_CREATE),
        ).kernel_event

        self.assertEqual(
            (observed.task_record.entry, observed.task_record.arg,
             observed.task_record.stack_top, observed.task_record.size),
            (0xBFC27735, 0x9FC21B08, 0x9FC1BDF0, 0x4B0),
        )
        self.assertEqual((observed.task_id, observed.task_flags), (3, 0xFF))
        self.assertIsNone(unknown.task_record)
        self.assertIsNone(observed.result)
        self.assertEqual(boundary.kernel_registry.slots(), (None,) * 8)

    def test_task_and_debug_operations_are_recorded_without_effects(self) -> None:
        boundary = UsoundCallbackBoundary(kernel_image=load_kernel())

        task = boundary.trap(KERNEL_MODULE_ID, (1, 2, 3, OP_TASK_CREATE))
        debug = boundary.trap(KERNEL_MODULE_ID, (0x1234, 0, 0, OP_DEBUG_PRINT))

        self.assertEqual(task.kernel_event.label, "synthetic=task-create-recorded")
        self.assertEqual(debug.kernel_event.label, "synthetic=debug-print-recorded")
        self.assertIsNone(task.kernel_event.result)
        self.assertIsNone(debug.kernel_event.result)
        self.assertEqual(boundary.kernel_registry.slots(), (None,) * 8)

    def test_kernel_image_hash_mismatch_rejects_model_before_calls(self) -> None:
        image = bytearray(load_kernel())
        image[-1] ^= 1

        with self.assertRaisesRegex(ValueError, "SHA-256"):
            UsoundCallbackBoundary(kernel_image=bytes(image))

    def test_records_module_id_and_four_arguments(self) -> None:
        boundary = UsoundCallbackBoundary()
        call = boundary.trap(LIBC_MODULE_ID, (1, 2, 3, 0x1_0000_0004))
        self.assertEqual(call.module_id, LIBC_MODULE_ID)
        self.assertEqual(call.args, (1, 2, 3, 4))
        self.assertIsNone(call.exception)
        self.assertEqual(boundary.libc_module_call_count, 1)

    def test_udisk_module_call_records_abi_but_not_rom_effect(self) -> None:
        boundary = FirmwareBreak0Boundary()

        call = boundary.trap(UDISK_MODULE_ID, (0, 0, 0, 3))

        self.assertEqual(call.module_id, UDISK_MODULE_ID)
        self.assertEqual(call.args, (0, 0, 0, 3))

        with self.assertRaises(NotImplementedError):
            boundary.service_effect(call)

    def test_manager_module_40_poll_records_abi_without_inventing_effect(self) -> None:
        boundary = FirmwareBreak0Boundary()
        arguments = (0xFF00, 0x10003EF0, 4, 3)

        call = boundary.trap(MODULE_40_ID, arguments)

        self.assertEqual(call.module_id, MODULE_40_ID)
        self.assertEqual(call.args, arguments)

        with self.assertRaises(NotImplementedError):
            boundary.service_effect(call)

    def test_records_optional_exception_context_as_captured(self) -> None:
        boundary = UsoundCallbackBoundary()
        exception = Break0ExceptionContext(
            exception_code=9,
            epc=0x1_8005_26AB,
            bad_vaddr=0,
            status=0x1_0000_0002,
        )

        call = boundary.trap(
            LIBC_MODULE_ID,
            (1, 2, 3, 4),
            exception=exception,
        )

        self.assertEqual(call.exception.exception_code, 9)
        self.assertEqual(call.exception.epc, 0x8005_26AB)
        self.assertEqual(call.exception.bad_vaddr, 0)
        self.assertEqual(call.exception.status, 2)

    def test_derives_only_the_proven_handoff_when_ra_is_supplied(self) -> None:
        exception = Break0ExceptionContext(
            exception_code=9,
            epc=0x1_0000_0001,
            bad_vaddr=2,
            status=3,
            ra=0x1_0000_0004,
        )

        self.assertEqual(
            exception.handoff_trace(),
            {
                "handler_target": 0xBFC06D6C,
                "stores": [
                    {"address": 0x00013DD8, "value": 1},
                    {"address": 0x00013DDC, "value": 4},
                ],
                "provenance": (
                    "derived from ker_xsys.bin; register values caller-provided; "
                    "vector path unverified"
                ),
            },
        )

    def test_does_not_invent_handoff_without_caller_ra(self) -> None:
        exception = Break0ExceptionContext(9, 1, 2, 3)

        self.assertIsNone(exception.handoff_trace())

    def test_rejects_non_breakpoint_exception_code(self) -> None:
        with self.assertRaises(ValueError):
            Break0ExceptionContext(
                exception_code=8,
                epc=0,
                bad_vaddr=0,
                status=2,
            )

    def test_does_not_invent_kernel_service_effect(self) -> None:
        boundary = UsoundCallbackBoundary()
        call = boundary.trap(LIBC_MODULE_ID, (0, 0, 0, 0))
        with self.assertRaises(NotImplementedError):
            boundary.service_effect(call)

    def test_libc_memcpy_applies_only_with_an_explicit_memory_model(self) -> None:
        boundary = UsoundCallbackBoundary()
        memory = ByteMemory()
        memory.write(0x1000, b"M30!")
        call = boundary.trap(LIBC_MODULE_ID, (0x2000, 0x1000, 4, LIBC_MEMCPY))

        event = boundary.service_effect(call, memory=memory)

        self.assertEqual(memory.read(0x2000, 4), b"M30!")
        self.assertEqual(event.operation, LIBC_MEMCPY)
        self.assertEqual(
            event.label,
            "synthetic=libc-memcpy;operation-name=SDK-match;M30-binding=inference",
        )

    def test_libc_memset_uses_the_low_byte_of_the_fill_argument(self) -> None:
        boundary = UsoundCallbackBoundary()
        memory = ByteMemory()
        call = boundary.trap(LIBC_MODULE_ID, (0x3000, 0x1234, 4, LIBC_MEMSET))

        event = boundary.service_effect(call, memory=memory)

        self.assertEqual(memory.read(0x3000, 4), bytes((0x34,)) * 4)
        self.assertEqual(event.operation, LIBC_MEMSET)
        self.assertEqual(
            event.label,
            "synthetic=libc-memset;operation-name=SDK-match;M30-binding=inference",
        )

    def test_unknown_libc_operation_stays_unimplemented(self) -> None:
        boundary = UsoundCallbackBoundary()
        call = boundary.trap(LIBC_MODULE_ID, (0, 0, 0, 2))

        with self.assertRaisesRegex(NotImplementedError, "operation 0x2"):
            boundary.service_effect(call, memory=ByteMemory())

    def test_rejects_unknown_module_id(self) -> None:
        boundary = UsoundCallbackBoundary()
        call = boundary.trap(0x99, (0, 0, 0, 0))
        with self.assertRaises(ValueError):
            boundary.service_effect(call)


if __name__ == "__main__":
    unittest.main()
