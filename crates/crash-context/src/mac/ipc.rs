//! Unfortunately, sending a [`CrashContext`] to another process on Macos
//! needs to be done via mach ports, as, for example, `mach_task_self` is a
//! special handle that needs to be translated into the "actual" task when used
//! by another process, this _might_ be possible completely in userspace, but
//! examining the source code for this leads me to believe that there are enough
//! footguns, particularly around security, that this might take a while, so for
//! now, if you need to use a [`CrashContext`] across processes, you need
//! to use the IPC mechanisms here to get meaningful/accurate data
//!
//! Note that in all cases of an optional timeout, a `None` will return
//! immediately regardless of whether the messaged has been enqueued or
//! dequeued from the kernel queue, so it is _highly_ recommended to use
//! reasonable timeouts for sending and receiving messages between processes.

use crate::CrashContext;
use mach2::{
    bootstrap, kern_return::KERN_SUCCESS, mach_port, message as msg, port, task,
    task_special_ports::TASK_BOOTSTRAP_PORT, traps::mach_task_self,
};
pub use mach2::{kern_return::kern_return_t, message::mach_msg_return_t};
use std::{ffi::CStr, time::Duration};

unsafe extern "C" {
    /// From `<usr/include/mach/mach_traps.h>`, there is no binding for this in mach2
    pub fn pid_for_task(task: port::mach_port_name_t, pid: *mut i32) -> kern_return_t;
}

/// <https://github.com/apple-oss-distributions/xnu/blob/e6231be02a03711ca404e5121a151b24afbff733/osfmk/mach/message.h#L379-L391>
#[repr(C, packed(4))]
struct MachMsgPortDescriptor {
    name: u32,
    __pad1: u32,
    __pad2: u16,
    disposition: u8,
    __type: u8,
}

impl MachMsgPortDescriptor {
    fn new(name: u32, disposition: u32) -> Self {
        Self {
            name,
            disposition: disposition as u8,
            __pad1: 0,
            __pad2: 0,
            __type: msg::MACH_MSG_PORT_DESCRIPTOR as u8,
        }
    }
}

#[repr(C, packed(4))]
struct MachMsgBody {
    pub descriptor_count: u32,
}

#[repr(C, packed(4))]
pub struct MachMsgTrailer {
    pub kind: u32,
    pub size: u32,
}

/// <https://github.com/apple-oss-distributions/xnu/blob/e6231be02a03711ca404e5121a151b24afbff733/osfmk/mach/message.h#L545-L552>
#[repr(C, packed(4))]
struct MachMsgHeader {
    pub bits: u32,
    pub size: u32,
    pub remote_port: u32,
    pub local_port: u32,
    pub voucher_port: u32,
    pub id: u32,
}

/// The actual crash context message sent and received. This message is a single
/// struct since it needs to be contiguous block of memory. I suppose it's like
/// this because people are expected to use MIG to generate the interface code,
/// but it's ugly as hell regardless.
#[repr(C, packed(4))]
struct CrashContextMessage {
    head: MachMsgHeader,
    /// When providing port descriptors, this must be present to say how many
    /// of them follow the header and body
    body: MachMsgBody,
    // These are the really the critical piece of the payload, during
    // sending (or receiving?) these are turned into descriptors that
    // can actually be used by another process
    /// The task that crashed (ie `mach_task_self`)
    task: MachMsgPortDescriptor,
    /// The thread that crashed
    crash_thread: MachMsgPortDescriptor,
    /// The handler thread, probably, but not necessarily `mach_thread_self`
    handler_thread: MachMsgPortDescriptor,
    // Port opened by the client to receive an ack from the server
    ack_port: MachMsgPortDescriptor,
    /// Combination of the FLAG_* constants
    flags: u32,
    /// The exception type
    exception_kind: u32,
    /// The exception code
    exception_code: u64,
    /// The optional exception subcode
    exception_subcode: u64,
    /// We don't actually send this, but it's tacked on by the kernel :(
    _trailer: MachMsgTrailer,
}

impl CrashContextMessage {
    /// Checks that a received message has the layout sent by [`Client`], with
    /// 4 send rights and no reply port
    fn is_valid(&self) -> bool {
        let is_send_right = |desc: &MachMsgPortDescriptor| {
            desc.__type == msg::MACH_MSG_PORT_DESCRIPTOR as u8
                // MACH_MSG_TYPE_PORT_SEND, the received form of a send right
                && desc.disposition == msg::MACH_MSG_TYPE_MOVE_SEND as u8
        };

        let (bits, size, reply_port, count) = (
            self.head.bits,
            self.head.size,
            self.head.remote_port,
            self.body.descriptor_count,
        );

        bits & msg::MACH_MSGH_BITS_COMPLEX != 0
            && size as usize == std::mem::size_of::<Self>() - std::mem::size_of::<MachMsgTrailer>()
            && reply_port == port::MACH_PORT_NULL
            && count == 4
            && is_send_right(&self.task)
            && is_send_right(&self.crash_thread)
            && is_send_right(&self.handler_thread)
            && is_send_right(&self.ack_port)
    }
}

const FLAG_HAS_EXCEPTION: u32 = 0x1;
const FLAG_HAS_SUBCODE: u32 = 0x2;

/// Message sent from the [`Receiver`] upon receiving and handling a [`CrashContextMessage`]
#[repr(C, packed(4))]
struct AcknowledgementMessage {
    head: MachMsgHeader,
    result: u32,
    _trailer: MachMsgTrailer,
}

/// An error that can occur while interacting with mach ports
#[derive(Copy, Clone, Debug)]
pub enum Error {
    /// A kernel error will generally indicate an error occurred while creating
    /// or modifying a mach port
    Kernel(kern_return_t),
    /// A message error indicates an error occurred while sending or receiving
    /// a message on a mach port
    Message(mach_msg_return_t),
}

impl std::error::Error for Error {}

use std::fmt;

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // TODO: use a good string for the error codes
        write!(f, "{:?}", self)
    }
}

macro_rules! kern {
    ($call:expr) => {{
        let res = $call;

        if res != KERN_SUCCESS {
            return Err(Error::Kernel(res));
        }
    }};
}

macro_rules! msg {
    ($call:expr) => {{
        let res = $call;

        if res != msg::MACH_MSG_SUCCESS {
            return Err(Error::Message(res));
        }
    }};
}

/// A send right owned by the current task, released on drop
struct OwnedSendRight(port::mach_port_t);

impl OwnedSendRight {
    /// # Safety
    ///
    /// The caller must own a send right for `name`, which must be considered
    /// transferred to the returned value.
    unsafe fn from_raw(name: port::mach_port_t) -> Self {
        Self(name)
    }

    fn as_raw(&self) -> port::mach_port_t {
        self.0
    }

    /// Moves into a raw value without releasing it.
    fn into_raw(self) -> port::mach_port_t {
        std::mem::ManuallyDrop::new(self).0
    }
}

impl Drop for OwnedSendRight {
    fn drop(&mut self) {
        // SAFETY: syscall
        unsafe {
            mach_port::mach_port_deallocate(mach_task_self(), self.0);
        }
    }
}

/// A receive right owned by the current task, released on drop
struct OwnedReceiveRight(port::mach_port_t);

impl OwnedReceiveRight {
    /// # Safety
    ///
    /// The caller must own a receive right for `name`, which is transferred
    /// to the returned value.
    unsafe fn from_raw(name: port::mach_port_t) -> Self {
        Self(name)
    }

    fn as_raw(&self) -> port::mach_port_t {
        self.0
    }
}

impl Drop for OwnedReceiveRight {
    fn drop(&mut self) {
        // SAFETY: syscall
        unsafe {
            // Not using mach_port_destruct, associated send rights should be in their
            // own OwnedSendRight wrapper.
            mach_port::mach_port_mod_refs(
                mach_task_self(),
                self.0,
                port::MACH_PORT_RIGHT_RECEIVE,
                -1,
            );
        }
    }
}

/// Get a send right to the bootstrap port of the current task
fn task_bootstrap_port() -> Result<OwnedSendRight, Error> {
    // SAFETY: syscall.
    unsafe {
        let mut task_bootstrap_port = 0;
        kern!(task::task_get_special_port(
            mach_task_self(),
            TASK_BOOTSTRAP_PORT,
            &mut task_bootstrap_port
        ));

        Ok(OwnedSendRight::from_raw(task_bootstrap_port))
    }
}

/// Sends a [`CrashContext`] from a crashing process to another process running
/// a [`Server`] with the same name
pub struct Client {
    port: OwnedSendRight,
}

impl Client {
    /// Attempts to create a new client that can send messages to a [`Server`]
    /// that was created with the specified name.
    ///
    /// # Errors
    ///
    /// The specified port is not available for some reason, if you expect the
    /// port to be created you can retry this function until it connects.
    pub fn create(name: &CStr) -> Result<Self, Error> {
        let task_bootstrap_port = task_bootstrap_port()?;
        // SAFETY: syscalls.
        unsafe {
            let mut port = 0;
            kern!(bootstrap::bootstrap_look_up(
                task_bootstrap_port.as_raw(),
                name.as_ptr(),
                &mut port
            ));

            Ok(Self {
                port: OwnedSendRight::from_raw(port),
            })
        }
    }

    /// Sends the specified [`CrashContext`] to a [`Server`].
    ///
    /// If the ack from the [`Server`] times out `Ok(None)` is returned, otherwise
    /// it is the value specified in the [`Server`] process to [`Acknowledger::send_ack`]
    ///
    /// # Errors
    ///
    /// The send of the [`CrashContext`] or the receive of the ack fails.
    pub fn send_crash_context(
        &self,
        ctx: &CrashContext,
        send_timeout: Option<Duration>,
        receive_timeout: Option<Duration>,
    ) -> Result<Option<u32>, Error> {
        // SAFETY: syscalls. Again, the user has no invariants to uphold, so
        // the function itself is not marked unsafe
        unsafe {
            // Create a new port to receive a response from the reciving end of
            // this port so we that we know when it has actually processed the
            // CrashContext, which is (presumably) interesting for the caller. If
            // that is not interesting they can set the receive_timeout to 0 to
            // just return immediately
            let mut ack_port = AckReceiver::new()?;

            let (flags, exception_kind, exception_code, exception_subcode) =
                if let Some(exc) = ctx.exception {
                    (
                        FLAG_HAS_EXCEPTION
                            | if exc.subcode.is_some() {
                                FLAG_HAS_SUBCODE
                            } else {
                                0
                            },
                        exc.kind,
                        exc.code,
                        exc.subcode.unwrap_or_default(),
                    )
                } else {
                    (0, 0, 0, 0)
                };

            let mut msg = CrashContextMessage {
                head: MachMsgHeader {
                    bits: msg::MACH_MSG_TYPE_COPY_SEND | msg::MACH_MSGH_BITS_COMPLEX,
                    // We don't send the trailer, that's added by the kernel
                    size: std::mem::size_of::<CrashContextMessage>() as u32
                        - std::mem::size_of::<MachMsgTrailer>() as u32,
                    remote_port: self.port.as_raw(),
                    local_port: port::MACH_PORT_NULL,
                    voucher_port: port::MACH_PORT_NULL,
                    id: 0,
                },
                body: MachMsgBody {
                    descriptor_count: 4,
                },
                task: MachMsgPortDescriptor::new(ctx.task, msg::MACH_MSG_TYPE_COPY_SEND),
                crash_thread: MachMsgPortDescriptor::new(ctx.thread, msg::MACH_MSG_TYPE_COPY_SEND),
                handler_thread: MachMsgPortDescriptor::new(
                    ctx.handler_thread,
                    msg::MACH_MSG_TYPE_COPY_SEND,
                ),
                ack_port: MachMsgPortDescriptor::new(
                    ack_port.send.as_raw(),
                    msg::MACH_MSG_TYPE_COPY_SEND,
                ),
                flags,
                exception_kind,
                exception_code,
                exception_subcode,
                // We don't actually send this but I didn't feel like making
                // two types
                _trailer: MachMsgTrailer { kind: 0, size: 8 },
            };

            // Try to actually send the message to the Server
            msg!(msg::mach_msg(
                ((&mut msg.head) as *mut MachMsgHeader).cast(),
                msg::MACH_SEND_MSG | msg::MACH_SEND_TIMEOUT,
                msg.head.size,
                0,
                port::MACH_PORT_NULL,
                send_timeout
                    .map(|st| st.as_millis() as u32)
                    .unwrap_or_default(),
                port::MACH_PORT_NULL
            ));

            // Wait for a response from the Server
            match ack_port.recv_ack(receive_timeout) {
                Ok(result) => Ok(Some(result)),
                Err(Error::Message(msg::MACH_RCV_TIMED_OUT)) => Ok(None),
                Err(e) => Err(e),
            }
        }
    }
}

/// Returned from [`Server::try_recv_crash_context`] when a [`Client`] has sent
/// a crash context
pub struct ReceivedCrashContext {
    /// The crash context sent by a [`Client`]
    pub crash_context: CrashContext,
    /// Allows the sending of an ack back to the [`Client`] to acknowledge that
    /// your code has received and processed the [`CrashContext`]
    pub acker: Acknowledger,
    /// The process id of the process the [`Client`] lives in. This is retrieved
    /// via `pid_for_task`.
    pub pid: u32,
}

/// Receives a [`CrashContext`] from another process
pub struct Server {
    port: OwnedReceiveRight,
}

impl Server {
    /// Creates a new [`Server`] "bound" to the specified service name.
    ///
    /// # Errors
    ///
    /// We fail to acquire the bootstrap port, or fail to register the service.
    pub fn create(name: &CStr) -> Result<Self, Error> {
        let task_bootstrap_port = task_bootstrap_port()?;
        // SAFETY: syscalls.
        unsafe {
            let mut port = 0;
            // Note that Breakpad uses bootstrap_register instead of this function as
            // MacOS 10.5 apparently deprecated bootstrap_register and then provided
            // bootstrap_check_in, but broken. However, 10.5 had its most recent update
            // over 13 years ago, and is not supported by Apple, so why should we?
            kern!(bootstrap::bootstrap_check_in(
                task_bootstrap_port.as_raw(),
                name.as_ptr(),
                &mut port,
            ));

            Ok(Self {
                port: OwnedReceiveRight::from_raw(port),
            })
        }
    }

    /// Attempts to retrieve a [`CrashContext`] sent from a crashing process.
    ///
    /// Note that in event of a timeout, this method will return `Ok(None)` to
    /// indicate that a crash context was unavailable rather than an error.
    ///
    /// # Errors
    ///
    /// We fail to receive the [`CrashContext`] message for a reason other than
    /// one not being in the queue, or we fail to translate the task identifier
    /// into a pid
    pub fn try_recv_crash_context(
        &mut self,
        timeout: Option<Duration>,
    ) -> Result<Option<ReceivedCrashContext>, Error> {
        // SAFETY: syscalls. The caller has no invariants to uphold, so the
        // entire function is not marked unsafe.
        unsafe {
            let mut crash_ctx_msg: CrashContextMessage = std::mem::zeroed();
            crash_ctx_msg.head.local_port = self.port.as_raw();

            let ret = msg::mach_msg(
                ((&mut crash_ctx_msg.head) as *mut MachMsgHeader).cast(),
                msg::MACH_RCV_MSG | msg::MACH_RCV_TIMEOUT,
                0,
                std::mem::size_of::<CrashContextMessage>() as u32,
                self.port.as_raw(),
                timeout.map(|t| t.as_millis() as u32).unwrap_or_default(),
                port::MACH_PORT_NULL,
            );

            if ret == msg::MACH_RCV_TIMED_OUT {
                return Ok(None);
            } else if ret != msg::MACH_MSG_SUCCESS {
                return Err(Error::Message(ret));
            }

            // Anyone can send to our port, so make sure the message actually
            // carries the rights we expect before we take ownership of them,
            // otherwise we would be releasing names chosen by the sender.
            if !crash_ctx_msg.is_valid() {
                msg::mach_msg_destroy(((&mut crash_ctx_msg.head) as *mut MachMsgHeader).cast());
                return Err(Error::Message(msg::MACH_RCV_INVALID_TYPE));
            }

            // Transfer ownership as soon as possible to avoid leaks if anything goes wrong
            let task = OwnedSendRight::from_raw(crash_ctx_msg.task.name);
            let crash_thread = OwnedSendRight::from_raw(crash_ctx_msg.crash_thread.name);
            let handler_thread = OwnedSendRight::from_raw(crash_ctx_msg.handler_thread.name);
            let ack_port = OwnedSendRight::from_raw(crash_ctx_msg.ack_port.name);

            // Translate the task to a pid so the user doesn't have to do it
            // since there is not a binding available in libc/mach/mach2 for it
            let mut pid = 0;
            kern!(pid_for_task(task.as_raw(), &mut pid));

            // Reconstruct a crash context from the message we received
            let exception = if crash_ctx_msg.flags & FLAG_HAS_EXCEPTION != 0 {
                Some(crate::ExceptionInfo {
                    kind: crash_ctx_msg.exception_kind,
                    code: crash_ctx_msg.exception_code,
                    subcode: (crash_ctx_msg.flags & FLAG_HAS_SUBCODE != 0)
                        .then_some(crash_ctx_msg.exception_subcode),
                })
            } else {
                None
            };

            // The caller takes ownership of these rights
            let crash_context = CrashContext {
                task: task.into_raw(),
                thread: crash_thread.into_raw(),
                handler_thread: handler_thread.into_raw(),
                exception,
            };

            // Provide a way for the user to tell the client when they are done
            // processing the crash context, unless the specified port was not
            // set or somehow died immediately
            let ack_name = ack_port.as_raw();
            let acker = Acknowledger {
                port: (ack_name != port::MACH_PORT_DEAD && ack_name != port::MACH_PORT_NULL)
                    .then_some(ack_port),
            };

            Ok(Some(ReceivedCrashContext {
                crash_context,
                acker,
                pid: pid as u32,
            }))
        }
    }
}

/// Used by a process running the [`Server`] to send a response back to the
/// [`Client`] that sent a [`CrashContext`] after it has finished
/// processing.
pub struct Acknowledger {
    port: Option<OwnedSendRight>,
}

impl Acknowledger {
    /// Sends an ack back to the client that sent a [`CrashContext`]
    ///
    /// # Errors
    ///
    /// We fail to send the ack to the port created in the [`Client`] process
    pub fn send_ack(&mut self, ack: u32, timeout: Option<Duration>) -> Result<(), Error> {
        if let Some(port) = &self.port {
            // SAFETY: syscalls. The caller has no invariants to uphold, so the
            // entire function is not marked unsafe.
            unsafe {
                let mut msg = AcknowledgementMessage {
                    head: MachMsgHeader {
                        bits: msg::MACH_MSG_TYPE_COPY_SEND,
                        size: std::mem::size_of::<AcknowledgementMessage>() as u32
                            - std::mem::size_of::<MachMsgTrailer>() as u32,
                        remote_port: port.as_raw(),
                        local_port: port::MACH_PORT_NULL,
                        voucher_port: port::MACH_PORT_NULL,
                        id: 0,
                    },
                    result: ack,
                    _trailer: MachMsgTrailer { kind: 0, size: 8 },
                };

                // Try to actually send the message
                msg!(msg::mach_msg(
                    ((&mut msg.head) as *mut MachMsgHeader).cast(),
                    msg::MACH_SEND_MSG | msg::MACH_SEND_TIMEOUT,
                    msg.head.size,
                    0,
                    port::MACH_PORT_NULL,
                    timeout.map(|t| t.as_millis() as u32).unwrap_or_default(),
                    port::MACH_PORT_NULL
                ));

                Ok(())
            }
        } else {
            Ok(())
        }
    }
}

/// Used by [`Sender::send_crash_context`] to create a port to receive the
/// external process's response to sending a [`CrashContext`]
struct AckReceiver {
    recv: OwnedReceiveRight,
    /// Send right on the same port name, to be copied to the [`Server`]
    send: OwnedSendRight,
}

impl AckReceiver {
    /// Allocates a new port to receive an ack from a [`Server`]
    ///
    /// # Errors
    ///
    /// We fail to allocate a port, or fail to add a send right to it.
    ///
    /// # Safety
    ///
    /// Performs syscalls. Only used internally hence the entire function being
    /// marked unsafe.
    unsafe fn new() -> Result<Self, Error> {
        unsafe {
            let mut port = 0;
            kern!(mach_port::mach_port_allocate(
                mach_task_self(),
                port::MACH_PORT_RIGHT_RECEIVE,
                &mut port
            ));
            let recv = OwnedReceiveRight::from_raw(port);

            kern!(mach_port::mach_port_insert_right(
                mach_task_self(),
                port,
                port,
                msg::MACH_MSG_TYPE_MAKE_SEND
            ));

            Ok(Self {
                recv,
                send: OwnedSendRight::from_raw(port),
            })
        }
    }

    /// Waits for the specified duration to receive a result from the [`Server`]
    /// that was sent a [`CrashContext`]
    ///
    /// # Errors
    ///
    /// We fail to receive an ack for some reason
    ///
    /// # Safety
    ///
    /// Performs syscalls. Only used internally hence the entire function being
    /// marked unsafe.
    unsafe fn recv_ack(&mut self, timeout: Option<Duration>) -> Result<u32, Error> {
        unsafe {
            let mut ack = AcknowledgementMessage {
                head: MachMsgHeader {
                    bits: 0,
                    size: std::mem::size_of::<AcknowledgementMessage>() as u32,
                    remote_port: port::MACH_PORT_NULL,
                    local_port: self.recv.as_raw(),
                    voucher_port: port::MACH_PORT_NULL,
                    id: 0,
                },
                result: 0,
                _trailer: MachMsgTrailer { kind: 0, size: 8 },
            };

            // Wait for a response from the Server
            msg!(msg::mach_msg(
                ((&mut ack.head) as *mut MachMsgHeader).cast(),
                msg::MACH_RCV_MSG | msg::MACH_RCV_TIMEOUT,
                0,
                ack.head.size,
                self.recv.as_raw(),
                timeout.map(|t| t.as_millis() as u32).unwrap_or_default(),
                port::MACH_PORT_NULL
            ));

            Ok(ack.result)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AckReceiver, CrashContextMessage, Error, MachMsgBody, MachMsgHeader, MachMsgPortDescriptor,
        MachMsgTrailer, Server, kern_return_t, port,
    };
    use mach2::{
        kern_return::{KERN_INVALID_NAME, KERN_SUCCESS},
        mach_port, message as msg,
        traps::mach_task_self,
    };
    use std::{ffi::CString, time::Duration};

    #[test]
    fn server_rejects_malformed_message() {
        let name = CString::new(format!("crash-context.malformed.{}", std::process::id()))
            .expect("invalid service name");
        let mut server = Server::create(&name).expect("failed to create server");
        let task = unsafe { mach_task_self() };
        let server_port = server.port.as_raw();
        let mut references = 0;

        unsafe {
            // A port the server process holds a send right to, which a
            // malicious sender would like to see released
            let mut victim = 0;
            assert_eq!(
                mach_port::mach_port_allocate(task, port::MACH_PORT_RIGHT_RECEIVE, &mut victim),
                KERN_SUCCESS
            );
            assert_eq!(
                mach_port::mach_port_insert_right(
                    task,
                    victim,
                    victim,
                    msg::MACH_MSG_TYPE_MAKE_SEND
                ),
                KERN_SUCCESS
            );

            // A simple message laid out like a crash context, so the kernel
            // copies the "descriptors" verbatim, without translating any rights
            let descriptor = || MachMsgPortDescriptor::new(victim, msg::MACH_MSG_TYPE_MOVE_SEND);
            let mut bogus = CrashContextMessage {
                head: MachMsgHeader {
                    bits: msg::MACH_MSG_TYPE_MAKE_SEND,
                    size: std::mem::size_of::<CrashContextMessage>() as u32
                        - std::mem::size_of::<MachMsgTrailer>() as u32,
                    remote_port: server_port,
                    local_port: port::MACH_PORT_NULL,
                    voucher_port: port::MACH_PORT_NULL,
                    id: 0,
                },
                body: MachMsgBody {
                    descriptor_count: 4,
                },
                task: descriptor(),
                crash_thread: descriptor(),
                handler_thread: descriptor(),
                ack_port: descriptor(),
                flags: 0,
                exception_kind: 0,
                exception_code: 0,
                exception_subcode: 0,
                _trailer: MachMsgTrailer { kind: 0, size: 8 },
            };
            assert_eq!(
                msg::mach_msg(
                    ((&mut bogus.head) as *mut MachMsgHeader).cast(),
                    msg::MACH_SEND_MSG | msg::MACH_SEND_TIMEOUT,
                    bogus.head.size,
                    0,
                    port::MACH_PORT_NULL,
                    1000,
                    port::MACH_PORT_NULL,
                ),
                msg::MACH_MSG_SUCCESS
            );

            assert!(matches!(
                server.try_recv_crash_context(Some(Duration::from_secs(1))),
                Err(Error::Message(msg::MACH_RCV_INVALID_TYPE))
            ));

            assert_eq!(
                mach_port_get_refs(task, victim, port::MACH_PORT_RIGHT_SEND, &mut references),
                KERN_SUCCESS
            );
            assert_eq!(references, 1);

            mach_port::mach_port_deallocate(task, victim);
            mach_port::mach_port_mod_refs(task, victim, port::MACH_PORT_RIGHT_RECEIVE, -1);
        }
    }

    #[test]
    fn server_drop_releases_receive_right() {
        let name = CString::new(format!("crash-context.server-drop.{}", std::process::id()))
            .expect("invalid service name");
        let server = Server::create(&name).expect("failed to create server");
        let task = unsafe { mach_task_self() };
        let port = server.port.as_raw();
        let mut references = 0;

        assert_eq!(
            unsafe {
                mach_port_get_refs(task, port, port::MACH_PORT_RIGHT_RECEIVE, &mut references)
            },
            KERN_SUCCESS
        );
        assert_eq!(references, 1);
        assert_eq!(
            unsafe { mach_port_get_refs(task, port, port::MACH_PORT_RIGHT_SEND, &mut references) },
            KERN_SUCCESS
        );
        assert_eq!(references, 0);

        drop(server);

        assert_eq!(
            unsafe {
                mach_port_get_refs(task, port, port::MACH_PORT_RIGHT_RECEIVE, &mut references)
            },
            KERN_INVALID_NAME
        );
    }

    #[test]
    fn ack_receiver_drop_releases_port_name() {
        let receiver = unsafe { AckReceiver::new() }.expect("failed to create ack receiver");
        let task = unsafe { mach_task_self() };
        let port = receiver.recv.as_raw();
        let mut references = 0;

        assert_eq!(
            unsafe {
                mach_port_get_refs(task, port, port::MACH_PORT_RIGHT_RECEIVE, &mut references)
            },
            KERN_SUCCESS
        );
        assert_eq!(references, 1);
        assert_eq!(
            unsafe { mach_port_get_refs(task, port, port::MACH_PORT_RIGHT_SEND, &mut references) },
            KERN_SUCCESS
        );
        assert_eq!(references, 1);

        drop(receiver);

        // KERN_INVALID_NAME only happens if *all* rights have been dropped.
        assert_eq!(
            unsafe {
                mach_port_get_refs(task, port, port::MACH_PORT_RIGHT_RECEIVE, &mut references)
            },
            KERN_INVALID_NAME
        );
    }

    unsafe extern "C" {
        fn mach_port_get_refs(
            task: port::mach_port_t,
            name: port::mach_port_name_t,
            right: port::mach_port_right_t,
            references: *mut port::mach_port_urefs_t,
        ) -> kern_return_t;
    }
}
