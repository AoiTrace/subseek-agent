package xray

import (
	"context"
	"fmt"
	"sync"

	"github.com/AoiTrace/subseek-agent/internal/limiter"
	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/transport"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/runtime/protoiface"
	"google.golang.org/protobuf/types/descriptorpb"
)

const rateLimitDispatcherTypeName = "subseek.agent.xray.RateLimitDispatcherConfig"

var (
	regMu       sync.RWMutex
	registries  = make(map[string]*limiter.Registry)
	rlMsgDesc   protoreflect.MessageDescriptor
	rlFieldDesc protoreflect.FieldDescriptor
)

// RegisterLimiterRegistry associates a Registry with an instance ID so concurrent
// core.Instance objects never share state globally.
func RegisterLimiterRegistry(id string, reg *limiter.Registry) {
	regMu.Lock()
	registries[id] = reg
	regMu.Unlock()
}

// UnregisterLimiterRegistry removes an instance's Registry binding on shutdown.
func UnregisterLimiterRegistry(id string) {
	regMu.Lock()
	delete(registries, id)
	regMu.Unlock()
}

func lookupRegistry(id string) *limiter.Registry {
	regMu.RLock()
	defer regMu.RUnlock()
	return registries[id]
}

// RateLimitDispatcherConfig is a pure-Go protobuf message registered into
// protoregistry.GlobalTypes and xray common.RegisterConfig without requiring protoc.
type RateLimitDispatcherConfig struct {
	RegistryID string
	unknown    []byte
}

func (c *RateLimitDispatcherConfig) ProtoReflect() protoreflect.Message {
	return &rlConfigReflect{cfg: c}
}

type rlConfigType struct{}

func (rlConfigType) New() protoreflect.Message {
	return &rlConfigReflect{cfg: &RateLimitDispatcherConfig{}}
}

func (rlConfigType) Zero() protoreflect.Message {
	return &rlConfigReflect{cfg: nil}
}

func (rlConfigType) Descriptor() protoreflect.MessageDescriptor {
	return rlMsgDesc
}

type rlConfigReflect struct {
	cfg *RateLimitDispatcherConfig
}

func (r *rlConfigReflect) Descriptor() protoreflect.MessageDescriptor { return rlMsgDesc }
func (r *rlConfigReflect) Type() protoreflect.MessageType             { return rlConfigType{} }
func (r *rlConfigReflect) New() protoreflect.Message                  { return rlConfigType{}.New() }
func (r *rlConfigReflect) Interface() protoreflect.ProtoMessage       { return r.cfg }
func (r *rlConfigReflect) IsValid() bool                              { return r.cfg != nil }
func (r *rlConfigReflect) ProtoMethods() *protoiface.Methods { return nil }

func (r *rlConfigReflect) Range(f func(protoreflect.FieldDescriptor, protoreflect.Value) bool) {
	if r.cfg != nil && r.cfg.RegistryID != "" {
		f(rlFieldDesc, protoreflect.ValueOfString(r.cfg.RegistryID))
	}
}

func (r *rlConfigReflect) Has(fd protoreflect.FieldDescriptor) bool {
	return r.cfg != nil && fd.Number() == 1 && r.cfg.RegistryID != ""
}

func (r *rlConfigReflect) Clear(fd protoreflect.FieldDescriptor) {
	if r.cfg != nil && fd.Number() == 1 {
		r.cfg.RegistryID = ""
	}
}

func (r *rlConfigReflect) Get(fd protoreflect.FieldDescriptor) protoreflect.Value {
	if r.cfg != nil && fd.Number() == 1 {
		return protoreflect.ValueOfString(r.cfg.RegistryID)
	}
	return protoreflect.ValueOfString("")
}

func (r *rlConfigReflect) Set(fd protoreflect.FieldDescriptor, v protoreflect.Value) {
	if r.cfg != nil && fd.Number() == 1 {
		r.cfg.RegistryID = v.String()
	}
}

func (r *rlConfigReflect) Mutable(protoreflect.FieldDescriptor) protoreflect.Value {
	panic("Mutable not supported on scalar field")
}

func (r *rlConfigReflect) NewField(protoreflect.FieldDescriptor) protoreflect.Value {
	return protoreflect.ValueOfString("")
}

func (r *rlConfigReflect) WhichOneof(protoreflect.OneofDescriptor) protoreflect.FieldDescriptor {
	return nil
}

func (r *rlConfigReflect) GetUnknown() protoreflect.RawFields {
	if r.cfg == nil {
		return nil
	}
	return r.cfg.unknown
}

func (r *rlConfigReflect) SetUnknown(raw protoreflect.RawFields) {
	if r.cfg != nil {
		r.cfg.unknown = append([]byte(nil), raw...)
	}
}

func init() {
	fdp := &descriptorpb.FileDescriptorProto{
		Name:    proto.String("subseek/agent/xray/dispatcher.proto"),
		Package: proto.String("subseek.agent.xray"),
		Syntax:  proto.String("proto3"),
		MessageType: []*descriptorpb.DescriptorProto{
			{
				Name: proto.String("RateLimitDispatcherConfig"),
				Field: []*descriptorpb.FieldDescriptorProto{
					{
						Name:     proto.String("registry_id"),
						Number:   proto.Int32(1),
						Label:    descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
						Type:     descriptorpb.FieldDescriptorProto_TYPE_STRING.Enum(),
						JsonName: proto.String("registryId"),
					},
				},
			},
		},
	}
	fd, err := protodesc.NewFile(fdp, nil)
	if err != nil {
		panic(fmt.Sprintf("subseek-agent: build RateLimitDispatcherConfig descriptor: %v", err))
	}
	rlMsgDesc = fd.Messages().ByName("RateLimitDispatcherConfig")
	rlFieldDesc = rlMsgDesc.Fields().ByName("registry_id")

	if err := protoregistry.GlobalTypes.RegisterMessage(rlConfigType{}); err != nil {
		panic(fmt.Sprintf("subseek-agent: register RateLimitDispatcherConfig proto: %v", err))
	}
	common.Must(common.RegisterConfig((*RateLimitDispatcherConfig)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		cfg := config.(*RateLimitDispatcherConfig)
		d := &RateLimitDispatcher{
			inner:      new(dispatcher.DefaultDispatcher),
			registryID: cfg.RegistryID,
		}
		if err := core.RequireFeatures(ctx, func(om outbound.Manager, router routing.Router, pm policy.Manager, sm stats.Manager, _ dns.Client) error {
			return d.inner.Init(&dispatcher.Config{}, om, router, pm, sm)
		}); err != nil {
			return nil, err
		}
		return d, nil
	}))
}

// RateLimitDispatcher delegates routing to DefaultDispatcher while enforcing
// per-user device limits, online IP limits (reject/kick_oldest), and dynamic
// RateWriter/RateReader throttling. Unlimited users bypass wrappers with zero overhead.
type RateLimitDispatcher struct {
	inner      *dispatcher.DefaultDispatcher
	registryID string
}

// Type implements common.HasType.
func (*RateLimitDispatcher) Type() interface{} {
	return routing.DispatcherType()
}

// Start implements common.Runnable.
func (d *RateLimitDispatcher) Start() error {
	return d.inner.Start()
}

// Close implements common.Closable.
func (d *RateLimitDispatcher) Close() error {
	return d.inner.Close()
}

func extractUserInboundAndIP(ctx context.Context) (email, inboundTag, sourceIP string) {
	inb := session.InboundFromContext(ctx)
	if inb == nil {
		return "", "", ""
	}
	if inb.User != nil {
		email = inb.User.Email
	}
	inboundTag = inb.Tag
	if inb.Source.Address != nil {
		sourceIP = inb.Source.Address.String()
	}
	return email, inboundTag, sourceIP
}

type linkKiller struct {
	mu     sync.Mutex
	link   *transport.Link
	killed bool
}

func (k *linkKiller) set(link *transport.Link) bool {
	k.mu.Lock()
	k.link = link
	alreadyKilled := k.killed
	k.mu.Unlock()
	if alreadyKilled && link != nil {
		common.Interrupt(link.Reader)
		_ = common.Close(link.Writer)
	}
	return alreadyKilled
}

func (k *linkKiller) kill() {
	k.mu.Lock()
	k.killed = true
	link := k.link
	k.mu.Unlock()
	if link != nil {
		common.Interrupt(link.Reader)
		_ = common.Close(link.Writer)
	}
}

// Dispatch implements routing.Dispatcher.
func (d *RateLimitDispatcher) Dispatch(ctx context.Context, dest net.Destination) (*transport.Link, error) {
	reg := lookupRegistry(d.registryID)
	rawEmail, inboundTag, sourceIP := extractUserInboundAndIP(ctx)
	tagFromEmail, baseEmail := limiter.SplitCompositeEmail(rawEmail)
	if inboundTag == "" {
		inboundTag = tagFromEmail
	}
	if reg == nil || baseEmail == "" {
		return d.inner.Dispatch(ctx, dest)
	}

	killer := &linkKiller{}
	lease, err := reg.AcquireConnWithInbound(baseEmail, inboundTag, sourceIP, killer.kill)
	if err != nil {
		return nil, err
	}

	link, err := d.inner.Dispatch(ctx, dest)
	if err != nil {
		lease.Release()
		return nil, err
	}
	if killer.set(link) {
		lease.Release()
		return nil, limiter.ErrOnlineIPLimitExceeded
	}
	context.AfterFunc(ctx, lease.Release)

	// Always attach lightweight RateWriter/RateReader so already-open long connections
	// react immediately to mid-stream ratelimit.push updates and track peak BPS per inbound.
	// When unlimited, RateWriter/RateReader bypass TokenBucket.WaitN cleanly.
	// In Dispatch(), returned inboundLink has Writer=uplink, Reader=downlink.
	link.Writer = limiter.NewRateWriter(ctx, link.Writer, reg, baseEmail, inboundTag, true)
	link.Reader = limiter.NewRateReader(ctx, link.Reader, reg, baseEmail, inboundTag, false)
	return link, nil
}

// DispatchLink implements routing.Dispatcher.
func (d *RateLimitDispatcher) DispatchLink(ctx context.Context, dest net.Destination, link *transport.Link) error {
	reg := lookupRegistry(d.registryID)
	rawEmail, inboundTag, sourceIP := extractUserInboundAndIP(ctx)
	tagFromEmail, baseEmail := limiter.SplitCompositeEmail(rawEmail)
	if inboundTag == "" {
		inboundTag = tagFromEmail
	}
	if reg == nil || baseEmail == "" {
		return d.inner.DispatchLink(ctx, dest, link)
	}

	killer := &linkKiller{}
	killer.set(link)
	lease, err := reg.AcquireConnWithInbound(baseEmail, inboundTag, sourceIP, killer.kill)
	if err != nil {
		common.Interrupt(link.Reader)
		_ = common.Close(link.Writer)
		return err
	}
	defer lease.Release()

	// Always attach lightweight RateReader/RateWriter for hot mid-connection limits and peak BPS per inbound.
	// In DispatchLink(), outboundLink has Reader=uplink, Writer=downlink (matches xray WrapLink).
	wrapped := &transport.Link{
		Reader: limiter.NewRateReader(ctx, link.Reader, reg, baseEmail, inboundTag, true),
		Writer: limiter.NewRateWriter(ctx, link.Writer, reg, baseEmail, inboundTag, false),
	}
	return d.inner.DispatchLink(ctx, dest, wrapped)
}

// InjectRateLimitDispatcher replaces *dispatcher.Config in cfg.App with
// *RateLimitDispatcherConfig bound to registryID.
func InjectRateLimitDispatcher(cfg *core.Config, registryID string) {
	replacement := serial.ToTypedMessage(&RateLimitDispatcherConfig{RegistryID: registryID})
	defaultDispType := serial.GetMessageType(&dispatcher.Config{})
	for i, msg := range cfg.App {
		if msg.Type == defaultDispType || msg.Type == rateLimitDispatcherTypeName {
			cfg.App[i] = replacement
			return
		}
	}
	cfg.App = append([]*serial.TypedMessage{replacement}, cfg.App...)
}
